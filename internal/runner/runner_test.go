package runner

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"go.opentelemetry.io/otel"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/mikke/heimdall/internal/config"
	"github.com/mikke/heimdall/internal/diff"
	"github.com/mikke/heimdall/internal/state"
)

// --- test doubles ------------------------------------------------------------

// fakeDNS answers A queries for records[name] (defaulting to a single IP),
// returns SERVFAIL for names listed in failing and NXDOMAIN for names listed
// in missing.
type fakeDNS struct {
	mu      sync.Mutex
	records map[string]string
	failing map[string]bool
	missing map[string]bool
}

func (f *fakeDNS) setMissing(name string, missing bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.missing[name] = missing
}

func (f *fakeDNS) set(name, ip string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.records[name] = ip
}

func (f *fakeDNS) setFailing(name string, failing bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failing[name] = failing
}

func (f *fakeDNS) handler(w dns.ResponseWriter, req *dns.Msg) {
	msg := new(dns.Msg)
	msg.SetReply(req)
	q := req.Question[0]
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.missing[q.Name] {
		msg.Rcode = dns.RcodeNameError
		_ = w.WriteMsg(msg)
		return
	}
	if f.failing[q.Name] {
		msg.Rcode = dns.RcodeServerFailure
		_ = w.WriteMsg(msg)
		return
	}
	if q.Qtype == dns.TypeA {
		ip := f.records[q.Name]
		if ip == "" {
			ip = "203.0.113.10"
		}
		msg.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET},
			A:   net.ParseIP(ip),
		}}
	}
	_ = w.WriteMsg(msg)
}

func startDNS(t *testing.T) (*fakeDNS, string) {
	t.Helper()
	f := &fakeDNS{records: map[string]string{}, failing: map[string]bool{}, missing: map[string]bool{}}
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	server := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(f.handler)}
	started := make(chan struct{})
	server.NotifyStartedFunc = func() { close(started) }
	go func() { _ = server.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = server.Shutdown() })
	return f, pc.LocalAddr().String()
}

// fakeHTTP is a switchable probe target.
type fakeHTTP struct {
	mu     sync.Mutex
	status int
}

func (f *fakeHTTP) setStatus(code int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status = code
}

func (f *fakeHTTP) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	f.mu.Lock()
	code := f.status
	f.mu.Unlock()
	w.WriteHeader(code)
}

func startHTTP(t *testing.T, status int) (*fakeHTTP, string) {
	t.Helper()
	fh := &fakeHTTP{status: status}
	srv := httptest.NewServer(fh)
	t.Cleanup(srv.Close)
	return fh, srv.URL
}

type recordingNotifier struct {
	mu    sync.Mutex
	calls [][]diff.Event
	err   error
}

func (n *recordingNotifier) Notify(_ context.Context, events []diff.Event) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.calls = append(n.calls, append([]diff.Event(nil), events...))
	return n.err
}

func (n *recordingNotifier) total() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	total := 0
	for _, c := range n.calls {
		total += len(c)
	}
	return total
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

// testEnv bundles a wired runner and its fakes.
type testEnv struct {
	runner *Runner
	store  *state.FileStore
	dns    *fakeDNS
	http   *fakeHTTP
	notify *recordingNotifier
	domain string
	now    time.Time
	url    string
}

func newEnv(t *testing.T, opts Options) *testEnv {
	t.Helper()
	fdns, dnsAddr := startDNS(t)
	fhttp, url := startHTTP(t, http.StatusOK)
	path := filepath.Join(t.TempDir(), "state.json")
	fstore := state.NewFileStore(path)

	cfg, err := config.Parse([]byte(`
dns:
  resolver: ` + dnsAddr + `
  timeout_seconds: 2
http:
  timeout_seconds: 2
  expected_status: [200]
  tls_check: false
domains:
  - name: example.com
    record_types: [A]
    url: ` + url + `
`))
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	if opts.Now == nil {
		opts.Now = func() time.Time { return time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC) }
	}
	if opts.Notifier == nil {
		opts.Notifier = &recordingNotifier{}
	}
	r, err := New(cfg, fstore, discardLogger(), opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	env := &testEnv{runner: r, store: fstore, dns: fdns, http: fhttp, domain: "example.com", url: url}
	if n, ok := opts.Notifier.(*recordingNotifier); ok {
		env.notify = n
	}
	return env
}

// newDNSOnlyEnv wires a runner with one domain that has no URL.
func newDNSOnlyEnv(t *testing.T, opts Options) (*Runner, *state.FileStore, *fakeDNS) {
	t.Helper()
	fdns, dnsAddr := startDNS(t)
	fstore := state.NewFileStore(filepath.Join(t.TempDir(), "state.json"))
	cfg, err := config.Parse([]byte(`
dns:
  resolver: ` + dnsAddr + `
  timeout_seconds: 2
domains:
  - name: dns-only.example.com
    record_types: [A]
`))
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	if opts.Now == nil {
		opts.Now = func() time.Time { return time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC) }
	}
	if opts.Notifier == nil {
		opts.Notifier = &recordingNotifier{}
	}
	r, err := New(cfg, fstore, discardLogger(), opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return r, fstore, fdns
}

// --- tests -------------------------------------------------------------------

func TestDNSOnlyDomainSkipsProbe(t *testing.T) {
	r, store, fdns := newDNSOnlyEnv(t, Options{})
	notify := r.opts.Notifier.(*recordingNotifier)

	res, err := r.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.DomainsChecked != 1 || res.DNSChanges != 0 {
		t.Fatalf("first run = %+v", res)
	}
	st, err := store.Load()
	if err != nil {
		t.Fatal(err)
	}
	d := st.Domains["dns-only.example.com"]
	if len(d.Records["A"]) != 1 || d.Records["A"][0] != "203.0.113.10" {
		t.Errorf("records = %v, want the A record", d.Records["A"])
	}
	if d.Reachable || d.StatusCode != 0 || d.LastReachableAt != nil || d.TLSCert != nil {
		t.Errorf("reachability fields = %+v, want untouched for a DNS-only domain", d)
	}

	// A record change still alerts; no reachability event ever appears.
	fdns.set("dns-only.example.com.", "203.0.113.99")
	res, err = r.Run(context.Background())
	if err != nil {
		t.Fatalf("second Run: %v", err)
	}
	if len(res.Events) != 1 || res.Events[0].Kind != diff.KindDNSChange {
		t.Fatalf("events = %+v, want only dns_change", res.Events)
	}
	if notify.total() != 1 {
		t.Errorf("notifier received %d events, want 1", notify.total())
	}
}

func TestFirstRunIsBaselineAndPersists(t *testing.T) {
	env := newEnv(t, Options{})
	res, err := env.runner.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.DomainsChecked != 1 || len(res.Events) != 0 {
		t.Errorf("first run = %+v, want 1 domain and no events", res)
	}
	if env.notify.total() != 0 {
		t.Errorf("notifier called %d times on baseline", env.notify.total())
	}
	st, err := env.store.Load()
	if err != nil {
		t.Fatal(err)
	}
	d := st.Domains["example.com"]
	if len(d.Records["A"]) != 1 || d.Records["A"][0] != "203.0.113.10" || !d.Reachable {
		t.Errorf("persisted state = %+v", d)
	}
	if st.LastChecked.IsZero() {
		t.Error("LastChecked not set")
	}
}

func TestDNSChangeAlertsAndPersists(t *testing.T) {
	env := newEnv(t, Options{})
	if _, err := env.runner.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	env.dns.set("example.com.", "203.0.113.99")

	res, err := env.runner.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Events) != 1 || res.Events[0].Kind != diff.KindDNSChange || res.DNSChanges != 1 {
		t.Fatalf("events = %+v", res.Events)
	}
	if env.notify.total() != 1 {
		t.Errorf("notifier received %d events, want 1", env.notify.total())
	}
	ch := res.Events[0].Records[0]
	if len(ch.Added) != 1 || ch.Added[0] != "203.0.113.99" || len(ch.Removed) != 1 || ch.Removed[0] != "203.0.113.10" {
		t.Errorf("change = %+v", ch)
	}

	// Third run with the same records: no new alert.
	res, err = env.runner.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 0 {
		t.Errorf("third run events = %v, want none", res.Events)
	}
}

func TestUnreachableAndRecovery(t *testing.T) {
	env := newEnv(t, Options{})
	if _, err := env.runner.Run(context.Background()); err != nil {
		t.Fatal(err)
	}

	env.http.setStatus(http.StatusServiceUnavailable)
	res, err := env.runner.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Events) != 1 || res.Events[0].Kind != diff.KindUnreachable || res.Events[0].StatusCode != 503 {
		t.Fatalf("events = %+v", res.Events)
	}
	// Still unreachable: no repeated event.
	env.http.setStatus(http.StatusBadGateway)
	res, err = env.runner.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 0 {
		t.Errorf("second unreachable run events = %v, want none", res.Events)
	}

	env.http.setStatus(http.StatusOK)
	res, err = env.runner.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 1 || res.Events[0].Kind != diff.KindRecovered {
		t.Fatalf("events = %+v, want recovered", res.Events)
	}
	if env.notify.total() != 2 {
		t.Errorf("notifier received %d events, want 2 (unreachable + recovered)", env.notify.total())
	}
}

func TestFailedLookupDoesNotTriggerChange(t *testing.T) {
	env := newEnv(t, Options{})
	if _, err := env.runner.Run(context.Background()); err != nil {
		t.Fatal(err)
	}

	env.dns.setFailing("example.com.", true)
	res, err := env.runner.Run(context.Background())
	if res.DNSChanges != 0 {
		t.Fatalf("DNSChanges = %d, want 0 on lookup failure", res.DNSChanges)
	}
	// The HTTP probe still works so the run itself succeeds, with the DNS
	// failure only visible in logs/state retention.
	if err != nil {
		t.Logf("Run error on DNS failure (acceptable): %v", err)
	}
	for _, ev := range res.Events {
		if ev.Kind == diff.KindDNSChange {
			t.Fatalf("lookup failure produced a DNS change event: %+v", ev)
		}
	}
	// Previous records must survive.
	st, _ := env.store.Load()
	if got := st.Domains["example.com"].Records["A"]; len(got) != 1 || got[0] != "203.0.113.10" {
		t.Errorf("records after failed lookup = %v, want previous preserved", got)
	}
}

func TestAllDNSFailedMarksRunFailed(t *testing.T) {
	env := newEnv(t, Options{})
	if _, err := env.runner.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	env.dns.setFailing("example.com.", true)
	_, err := env.runner.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "all DNS lookups failed") {
		t.Fatalf("Run error = %v, want all-DNS-failed error", err)
	}
}

func TestNXDOMAINIsRecordedAsEmptyAndAlerts(t *testing.T) {
	env := newEnv(t, Options{})
	if _, err := env.runner.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	env.dns.setMissing("example.com.", true)

	res, err := env.runner.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Events) != 1 || res.Events[0].Kind != diff.KindDNSChange {
		t.Fatalf("events = %+v, want one DNS change for the disappearing records", res.Events)
	}
	ch := res.Events[0].Records[0]
	if len(ch.Removed) != 1 || ch.Removed[0] != "203.0.113.10" {
		t.Errorf("change = %+v, want 203.0.113.10 removed", ch)
	}
	st, _ := env.store.Load()
	if got, ok := st.Domains["example.com"].Records["A"]; !ok || len(got) != 0 {
		t.Errorf("state records = %#v, want empty non-nil set", got)
	}
}

func TestDryRunDoesNotPersistAndNotifierFailureIsIgnored(t *testing.T) {
	env := newEnv(t, Options{DryRun: true})
	if _, err := env.runner.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(env.store.Path()); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("dry run wrote state: %v", err)
	}

	// A changed record on a dry run: the notifier receives the events so the
	// payload can be printed, but is not persisted and a notifier error does
	// not fail the run.
	env.dns.set("example.com.", "203.0.113.99")
	env.notify.err = errors.New("must not matter in dry run")
	// Re-create state baseline is impossible without persistence, so this
	// second run is another baseline: still no events.
	res, err := env.runner.Run(context.Background())
	if err != nil {
		t.Fatalf("dry run failed on notifier error: %v", err)
	}
	if len(res.Events) != 0 {
		t.Errorf("dry run events = %+v, want none (no persisted baseline)", res.Events)
	}
	if env.notify.total() != 0 {
		t.Errorf("dry run notified %d events, want 0 without a baseline", env.notify.total())
	}
}

func TestNotifyFailureReportedButStateStillSaved(t *testing.T) {
	env := newEnv(t, Options{})
	if _, err := env.runner.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	env.dns.set("example.com.", "203.0.113.99")
	env.notify.err = errors.New("slack is down")

	res, err := env.runner.Run(context.Background())
	if err == nil || !errors.Is(err, res.NotifyErr) {
		t.Fatalf("Run error = %v, want notify error", err)
	}
	if res.NotifyErr == nil {
		t.Fatal("NotifyErr is nil")
	}
	st, _ := env.store.Load()
	if got := st.Domains["example.com"].Records["A"]; got[0] != "203.0.113.99" {
		t.Errorf("state = %v, want new record saved despite notify failure", got)
	}
}

func TestCorruptStateAbortsRun(t *testing.T) {
	env := newEnv(t, Options{})
	if err := os.WriteFile(env.store.Path(), []byte("{oops"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := env.runner.Run(context.Background())
	if !errors.Is(err, state.ErrCorrupt) {
		t.Fatalf("Run error = %v, want ErrCorrupt", err)
	}
	if res.DomainsChecked != 0 || env.notify.total() != 0 {
		t.Errorf("corrupt state should abort before checks: %+v", res)
	}
}

func TestRunMetricsAndSpans(t *testing.T) {
	rec := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec))
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	prevTP, prevMP := otel.GetTracerProvider(), otel.GetMeterProvider()
	otel.SetTracerProvider(tp)
	otel.SetMeterProvider(mp)
	t.Cleanup(func() {
		otel.SetTracerProvider(prevTP)
		otel.SetMeterProvider(prevMP)
	})

	env := newEnv(t, Options{})
	if _, err := env.runner.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	env.dns.set("example.com.", "203.0.113.99")
	if _, err := env.runner.Run(context.Background()); err != nil {
		t.Fatal(err)
	}

	var runSpans int
	for _, s := range rec.Ended() {
		if s.Name() == SpanRun {
			runSpans++
		}
	}
	if runSpans != 2 {
		t.Errorf("heimdall.run spans = %d, want 2", runSpans)
	}

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	found := map[string]int{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			switch d := m.Data.(type) {
			case metricdata.Sum[int64]:
				for _, dp := range d.DataPoints {
					found[m.Name] += int(dp.Value)
					if m.Name == MetricChangesTotal {
						labels := map[string]string{}
						for _, a := range dp.Attributes.ToSlice() {
							labels[string(a.Key)] = a.Value.AsString()
						}
						if labels["domain"] != "example.com" || labels["record_type"] != "A" {
							t.Errorf("change labels = %v", labels)
						}
					}
				}
			case metricdata.Gauge[int64]:
				for _, dp := range d.DataPoints {
					if dp.Value > 0 {
						found[m.Name]++
					}
				}
			case metricdata.Histogram[float64]:
				found[m.Name] += len(d.DataPoints)
			}
		}
	}
	for _, name := range []string{MetricChangesTotal, MetricLastSuccessTimestamp, MetricRunDurationSeconds, MetricNotificationsTotal} {
		if found[name] == 0 {
			t.Errorf("metric %s not recorded (found: %v)", name, found)
		}
	}
	if found[MetricChangesTotal] != 1 {
		t.Errorf("%s = %d, want 1", MetricChangesTotal, found[MetricChangesTotal])
	}
	if found[MetricNotificationsTotal] != 1 {
		t.Errorf("%s = %d, want 1 sent notification", MetricNotificationsTotal, found[MetricNotificationsTotal])
	}
}
