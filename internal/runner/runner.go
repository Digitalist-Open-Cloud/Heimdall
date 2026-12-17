// Package runner orchestrates one Heimdall run: check every configured
// domain, diff against the stored state, send alerts and persist the new
// state.
package runner

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sort"
	"strings"
	"time"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"

	"github.com/mikke/heimdall/internal/config"
	"github.com/mikke/heimdall/internal/diff"
	"github.com/mikke/heimdall/internal/dns"
	"github.com/mikke/heimdall/internal/httpcheck"
	"github.com/mikke/heimdall/internal/state"
	"github.com/mikke/heimdall/internal/telemetry"
)

// Instrument names emitted per run. Labels stay low-cardinality: counts and
// outcome strings, never domain names or record values.
const (
	// SpanRun wraps the whole run.
	SpanRun = "heimdall.run"
	// MetricRunDurationSeconds is a histogram of run duration.
	MetricRunDurationSeconds = "dns_watch_run_duration_seconds"
	// MetricLastSuccessTimestamp is the unix time of the last successful run.
	// The stale-job alert is built on this.
	MetricLastSuccessTimestamp = "dns_watch_last_success_timestamp"
	// MetricChangesTotal counts detected DNS changes by domain and type.
	MetricChangesTotal = "dns_watch_changes_total"
	// MetricNotificationsTotal counts alert delivery attempts by kind and
	// result (sent, failed, suppressed, dry_run).
	MetricNotificationsTotal = "dns_watch_slack_notifications_total"
)

// Notifier delivers alerts. The Slack client (Phase 5) implements it; tests
// and dry runs use the recording or nil implementation.
type Notifier interface {
	Notify(ctx context.Context, events []diff.Event) error
}

// NotifierFunc adapts a function to Notifier.
type NotifierFunc func(ctx context.Context, events []diff.Event) error

func (f NotifierFunc) Notify(ctx context.Context, events []diff.Event) error { return f(ctx, events) }

// Options configures a Runner.
type Options struct {
	// Now overrides the clock (tests).
	Now func() time.Time
	// Notifier receives the events of a run. Nil discards them.
	Notifier Notifier
	// DryRun runs the checks and logs what would be alerted, without
	// persisting state.
	DryRun bool
	// Cooldown suppresses repeat alerts of the same kind per domain.
	Cooldown time.Duration
	// Getenv reads the secret environment variables named by per-domain auth
	// configuration. Nil uses os.Getenv.
	Getenv func(string) string
}

// Runner executes runs. It holds the clients needed for checks; state is
// loaded and saved per run through the Store.
type Runner struct {
	cfg      *config.Config
	store    state.Store
	resolver *dns.Resolver
	checker  *httpcheck.Checker
	log      *slog.Logger

	dnsInst  *dns.Instruments
	httpInst *httpcheck.Instruments

	tracer        trace.Tracer
	runDuration   metric.Float64Histogram
	lastSuccess   metric.Int64Gauge
	changes       metric.Int64Counter
	notifications metric.Int64Counter

	opts Options
}

// Result summarizes a finished run.
type Result struct {
	DomainsChecked int
	Events         []diff.Event
	// DNSChanges counts changed record types detected across all domains.
	DNSChanges int
	// NotifyErr is non-nil when the notifier failed to deliver the alerts.
	NotifyErr error
	// SaveErr is non-nil when the new state could not be persisted.
	SaveErr error
}

// New wires a Runner from configuration and the global telemetry providers.
func New(cfg *config.Config, store state.Store, log *slog.Logger, opts Options) (*Runner, error) {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Getenv == nil {
		opts.Getenv = os.Getenv
	}
	resolver, err := dns.New(cfg.DNS.Resolver, time.Duration(cfg.DNS.TimeoutSeconds)*time.Second)
	if err != nil {
		return nil, err
	}
	r := &Runner{
		cfg:      cfg,
		store:    store,
		resolver: resolver,
		checker: httpcheck.New(httpcheck.Options{
			Timeout:         cfg.HTTP.Timeout(),
			ExpectedStatus:  cfg.HTTP.ExpectedStatus,
			FollowRedirects: cfg.HTTP.FollowRedirectsEnabled(),
			UserAgent:       cfg.HTTP.UserAgent,
		}),
		log:      log,
		dnsInst:  dns.NewInstruments(),
		httpInst: httpcheck.NewInstruments(),
		opts:     opts,
	}
	r.initInstruments()
	return r, nil
}

func (r *Runner) initInstruments() {
	tp := otel.GetTracerProvider()
	mp := otel.GetMeterProvider()
	r.tracer = tp.Tracer(telemetry.RunnerScopeName)
	meter := mp.Meter(telemetry.RunnerScopeName)
	if h, err := meter.Float64Histogram(MetricRunDurationSeconds,
		metric.WithDescription("Duration of a Heimdall run"),
		metric.WithUnit("s"),
	); err == nil {
		r.runDuration = h
	}
	if g, err := meter.Int64Gauge(MetricLastSuccessTimestamp,
		metric.WithDescription("Unix timestamp of the last successful run"),
		metric.WithUnit("s"),
	); err == nil {
		r.lastSuccess = g
	}
	if c, err := meter.Int64Counter(MetricChangesTotal,
		metric.WithDescription("DNS record changes detected by domain and record type"),
		metric.WithUnit("{change}"),
	); err == nil {
		r.changes = c
	}
	if c, err := meter.Int64Counter(MetricNotificationsTotal,
		metric.WithDescription("Alert delivery attempts by event kind and result"),
		metric.WithUnit("{notification}"),
	); err == nil {
		r.notifications = c
	}
}

// Run performs one full run.
//
// A failed state load aborts the run before any check: without knowing the
// previous state every domain would look changed. A corrupt state file is
// reported as an error so the operator notices; the next run after the file
// is fixed (or removed) re-baselines.
func (r *Runner) Run(ctx context.Context) (Result, error) {
	start := r.opts.Now()
	ctx, span := r.tracer.Start(ctx, SpanRun)
	defer func() {
		dur := r.opts.Now().Sub(start)
		span.SetAttributes(attribute.Float64("heimdall.duration_seconds", dur.Seconds()))
		if r.runDuration != nil {
			r.runDuration.Record(ctx, dur.Seconds())
		}
		span.End()
	}()

	var res Result

	st, err := r.store.Load()
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, "load state failed")
		return res, fmt.Errorf("load state: %w", err)
	}

	now := r.opts.Now()
	next := st // shallow copy, Domains replaced below
	next.Domains = make(map[string]state.DomainState, len(st.Domains)+len(r.cfg.Domains))

	var allEvents []diff.Event
	var failedChecks int
	var probesRun int
	var allDNSFailed bool

	for _, d := range r.cfg.Domains {
		name := normalizeDomain(d.Name)
		obs, dnsErrs, allDNS := r.observe(ctx, d, now)
		if dnsErrs > 0 {
			failedChecks++
		}
		if allDNS {
			allDNSFailed = true
		}
		if d.ProbesReachability() {
			probesRun++
		}

		prev, hasPrev := st.Domains[name]
		out := diff.Compare(name, obs, prev, hasPrev, now, diff.Options{
			Cooldown:    r.opts.Cooldown,
			TLSWarnDays: r.cfg.HTTP.TLSWarnDays,
		})
		next.Domains[name] = out.State

		for _, ev := range out.Events {
			r.logEvent(ev)
			if ev.Kind == diff.KindDNSChange {
				res.DNSChanges++
				for _, ch := range ev.Records {
					if r.changes != nil {
						r.changes.Add(ctx, 1, metric.WithAttributes(
							attribute.String("domain", name),
							attribute.String("record_type", ch.Type),
						))
					}
				}
			}
		}
		allEvents = append(allEvents, out.Events...)
	}
	next.LastChecked = now
	res.DomainsChecked = len(r.cfg.Domains)
	res.Events = allEvents

	span.SetAttributes(
		attribute.Int("heimdall.domains", res.DomainsChecked),
		attribute.Int("heimdall.events", len(allEvents)),
		attribute.Int("heimdall.probes", probesRun),
	)

	// --- Alert --------------------------------------------------------------
	if len(allEvents) > 0 && r.opts.Notifier != nil {
		if r.opts.DryRun {
			// Dry runs call the notifier so the caller can print the payload,
			// but never send: the notifier in charge knows it is a dry run.
			_ = r.opts.Notifier.Notify(ctx, allEvents)
			r.recordNotifications(ctx, allEvents, "dry_run")
		} else if err := r.opts.Notifier.Notify(ctx, allEvents); err != nil {
			res.NotifyErr = fmt.Errorf("notify: %w", err)
			r.recordNotifications(ctx, allEvents, "failed")
			span.RecordError(res.NotifyErr)
			r.log.Warn("alert delivery failed", "error", err, "events", len(allEvents))
		} else {
			r.recordNotifications(ctx, allEvents, "sent")
		}
	}

	// --- Persist ------------------------------------------------------------
	if r.opts.DryRun {
		// Dry runs never write state, so they cannot suppress or trigger
		// later alerts.
	} else if err := r.store.Save(next); err != nil {
		res.SaveErr = fmt.Errorf("save state: %w", err)
		span.RecordError(res.SaveErr)
		r.log.Error("save state failed", "error", err)
	}

	// --- Outcome ------------------------------------------------------------
	// A run counts as successful when state was saved and either every check
	// produced usable data or only transient per-domain check failures
	// occurred (those are visible in events/metrics). If every DNS lookup
	// failed the resolver is unusable, which is not a successful run.
	runErr := errors.Join(res.NotifyErr, res.SaveErr)
	if !r.opts.DryRun && allDNSFailed && res.DomainsChecked > 0 {
		runErr = errors.Join(runErr, fmt.Errorf("all DNS lookups failed (resolver %s)", r.resolver.Server()))
	}
	if runErr != nil {
		span.SetStatus(codes.Error, runErr.Error())
		return res, runErr
	}

	if r.lastSuccess != nil {
		r.lastSuccess.Record(ctx, now.Unix())
	}
	span.SetAttributes(attribute.Int("heimdall.failed_checks", failedChecks))
	return res, nil
}

// observe performs the checks for one domain. dnsErrs counts record types
// whose lookup errored (as opposed to returning NOERROR or NXDOMAIN, both of
// which are valid answers). dnsFailed is true when no record type produced a
// usable answer at all.
func (r *Runner) observe(ctx context.Context, d config.Domain, now time.Time) (obs diff.Observation, dnsErrs int, dnsFailed bool) {
	name := normalizeDomain(d.Name)
	records := make(map[string][]string, len(d.RecordTypes))
	answered := 0
	for _, rt := range d.RecordTypes {
		res := r.dnsInst.Lookup(ctx, r.resolver, name, rt)
		switch res.Status {
		case dns.StatusOK:
			records[rt] = res.Records
			answered++
		case dns.StatusNXDomain:
			// The name does not exist: the record set is empty. This is a
			// real answer and shows up as a change if records existed before.
			records[rt] = []string{}
			answered++
		case dns.StatusError:
			dnsErrs++
			r.log.Warn("DNS lookup failed", "domain", name, "record_type", rt, "error", res.Err)
		}
	}
	if answered > 0 {
		obs.Records = records
	}

	// No URL: DNS-only domain. Reachability and TLS stay unknown, so the diff
	// sees no change and the stored reachability fields are left untouched.
	if !d.ProbesReachability() {
		return obs, dnsErrs, answered == 0 && len(d.RecordTypes) > 0
	}

	probeCfg := httpcheck.Probe{ExpectedStatus: d.ExpectedStatusFor(r.cfg.HTTP.ExpectedStatus)}
	if d.Auth != nil {
		resolved, err := d.ResolveAuth(r.opts.Getenv)
		if err != nil {
			// Without credentials the probe would hit a protected endpoint
			// unauthenticated and report a false outage. Record the failure
			// as a check error instead of a reachability transition.
			r.log.Error("auth configuration error", "domain", name, "error", err)
			return obs, dnsErrs + 1, false
		}
		probeCfg.Auth = &httpcheck.Auth{
			Type:     resolved.Type,
			Username: resolved.Username,
			Password: resolved.Password,
			Token:    resolved.Token,
			Header:   resolved.Header,
			Value:    resolved.Value,
		}
	}

	probe := r.httpInst.CheckProbe(ctx, r.checker, name, d.URL, now, probeCfg)
	if probe.Cert != nil && !r.cfg.HTTP.TLSCheckEnabled() {
		probe.Cert = nil
	}
	obs.Reachability = &probe
	obs.Cert = probe.Cert
	if !probe.Reachable {
		attrs := []any{"domain", name, "url", d.URL,
			"status_code", probe.StatusCode, "error_kind", string(probe.ErrorKind)}
		if probe.Stage != httpcheck.StageNone {
			attrs = append(attrs, "stage", string(probe.Stage))
		}
		attrs = append(attrs, "error", probe.Err)
		r.log.Warn("HTTP check failed", attrs...)
	}
	return obs, dnsErrs, answered == 0 && len(d.RecordTypes) > 0
}

func (r *Runner) logEvent(ev diff.Event) {
	switch ev.Kind {
	case diff.KindDNSChange:
		parts := make([]string, 0, len(ev.Records))
		for _, ch := range ev.Records {
			parts = append(parts, fmt.Sprintf("%s: +%v -%v", ch.Type, ch.Added, ch.Removed))
		}
		sort.Strings(parts)
		r.log.Info("DNS change detected", "domain", ev.Domain, "changes", parts)
	case diff.KindUnreachable:
		r.log.Warn("domain unreachable", "domain", ev.Domain, "status_code", ev.StatusCode,
			"error_kind", string(ev.ErrorKind), "error", ev.ErrorText)
	case diff.KindRecovered:
		r.log.Info("domain recovered", "domain", ev.Domain, "status_code", ev.StatusCode)
	case diff.KindTLSExpiring:
		r.log.Warn("TLS certificate expiring", "domain", ev.Domain,
			"expires_in_days", ev.TLSExpiresInDays, "not_after", ev.TLSNotAfter)
	case diff.KindTLSExpired:
		r.log.Warn("TLS certificate expired", "domain", ev.Domain,
			"expires_in_days", ev.TLSExpiresInDays, "not_after", ev.TLSNotAfter)
	}
}

func (r *Runner) recordNotifications(ctx context.Context, events []diff.Event, result string) {
	if r.notifications == nil {
		return
	}
	for _, ev := range events {
		r.notifications.Add(ctx, 1, metric.WithAttributes(
			attribute.String("kind", string(ev.Kind)),
			attribute.String("result", result),
		))
	}
}

func normalizeDomain(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}
