package httpcheck

import (
	"context"
	"net/http"
	"time"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"

	"github.com/mikke/heimdall/internal/telemetry"
)

// Instrument names emitted by reachability checks. Error strings and record
// values never go into metric labels: only domain, result and error_kind.
const (
	// MetricReachable is a gauge (0/1) per domain.
	MetricReachable = "dns_watch_reachable"
	// MetricTLSExpiryDays is a gauge of days until certificate expiry.
	MetricTLSExpiryDays = "dns_watch_tls_expiry_days"
	// SpanHTTPCheck wraps the HTTP request itself (created by otelhttp).
	SpanHTTPCheck = "HTTP GET"
	// SpanTLSCheck wraps reading the certificate expiry.
	SpanTLSCheck = "tls.check"
)

// Instruments bundles the metrics and the instrumented HTTP transport for
// reachability checks. A zero value records nothing except via otelhttp's
// global provider.
type Instruments struct {
	tracer        trace.Tracer
	reachable     metric.Int64Gauge
	tlsExpiryDays metric.Float64Gauge
}

// NewInstruments creates reachability instruments from the globally installed
// providers.
func NewInstruments() *Instruments {
	return newInstruments(otel.GetTracerProvider(), otel.GetMeterProvider())
}

func newInstruments(tp trace.TracerProvider, mp metric.MeterProvider) *Instruments {
	inst := &Instruments{tracer: tp.Tracer(telemetry.HTTPCheckScopeName)}
	if mp == nil {
		return inst
	}
	meter := mp.Meter(telemetry.HTTPCheckScopeName)
	if g, err := meter.Int64Gauge(
		MetricReachable,
		metric.WithDescription("Whether the domain URL answered with an expected status (1 = reachable)"),
		metric.WithUnit("1"),
	); err == nil {
		inst.reachable = g
	}
	if g, err := meter.Float64Gauge(
		MetricTLSExpiryDays,
		metric.WithDescription("Days until the TLS certificate of the domain URL expires"),
		metric.WithUnit("d"),
	); err == nil {
		inst.tlsExpiryDays = g
	}
	return inst
}

// Check probes domain's URL. The HTTP request runs under an otelhttp span
// (child of the current span, when there is one), and a tls.check span is
// recorded for HTTPS endpoints.
//
// Recorded metrics:
//   - dns_watch_reachable{domain, result, error_kind}: 1 or 0
//   - dns_watch_tls_expiry_days{domain}: days until NotAfter, when a
//     certificate was seen
func (i *Instruments) Check(ctx context.Context, checker *Checker, domain, rawURL string, now time.Time) Result {
	return i.CheckProbe(ctx, checker, domain, rawURL, now, Probe{})
}

// CheckProbe is Check with per-request settings (auth, expected status).
//
// Credentials in probe.Auth never become span attributes or metric labels;
// the only thing recorded about auth is whether credentials were attached.
func (i *Instruments) CheckProbe(ctx context.Context, checker *Checker, domain, rawURL string, now time.Time, probe Probe) Result {
	if i == nil {
		return checker.CheckProbe(ctx, rawURL, probe)
	}

	instrumented := checker.withTransport(func(base http.RoundTripper) http.RoundTripper {
		return otelhttp.NewTransport(base,
			otelhttp.WithSpanNameFormatter(func(_ string, _ *http.Request) string { return SpanHTTPCheck }),
		)
	})
	res := instrumented.CheckProbe(ctx, rawURL, probe)

	if i.reachable != nil {
		i.reachable.Record(ctx, boolToInt(res.Reachable), metric.WithAttributes(
			attribute.String("domain", domain),
			attribute.String("result", resultLabel(res)),
			attribute.String("error_kind", string(res.ErrorKind)),
		))
	}

	var span trace.Span
	if i.tracer != nil {
		ctx, span = i.tracer.Start(ctx, SpanTLSCheck)
		if span != nil && probe.Auth != nil {
			span.SetAttributes(attribute.Bool("http.auth_configured", true))
		}
		if span != nil && res.Stage != StageNone {
			span.SetAttributes(attribute.String("http.failure_stage", string(res.Stage)))
		}
	}
	if res.Cert != nil {
		days := res.Cert.ExpiresIn(now).Hours() / 24
		if span != nil {
			span.SetAttributes(attribute.Float64("tls.expires_in_days", days))
			if days < 0 {
				span.SetStatus(codes.Error, "certificate expired")
			}
		}
		if i.tlsExpiryDays != nil {
			i.tlsExpiryDays.Record(ctx, days, metric.WithAttributes(attribute.String("domain", domain)))
		}
	}
	if span != nil {
		span.End()
	}
	return res
}

func boolToInt(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

func resultLabel(res Result) string {
	if res.Reachable {
		return "reachable"
	}
	return "unreachable"
}
