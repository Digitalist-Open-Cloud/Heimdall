package dns

import (
	"context"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/metric"
	"go.opentelemetry.io/otel/trace"

	"github.com/mikke/heimdall/internal/telemetry"
)

// Instruments bundles the metrics for DNS lookups. A zero value is usable and
// records nothing, which keeps tests and dry runs free of global state.
type Instruments struct {
	tracer trace.Tracer
	checks metric.Int64Counter
}

// NewInstruments creates the DNS instruments from the globally installed
// providers.
func NewInstruments() *Instruments {
	return newInstruments(otel.GetTracerProvider(), otel.GetMeterProvider())
}

func newInstruments(tp trace.TracerProvider, mp metric.MeterProvider) *Instruments {
	inst := &Instruments{tracer: tp.Tracer(telemetry.DNSScopeName)}
	if mp == nil {
		return inst
	}
	meter := mp.Meter(telemetry.DNSScopeName)
	if c, err := meter.Int64Counter(
		MetricChecksTotal,
		metric.WithDescription("DNS record lookups by domain, record type and result"),
		metric.WithUnit("{lookup}"),
	); err == nil {
		inst.checks = c
	}
	return inst
}

// Lookup performs a DNS lookup wrapped in a span and records a check.
//
// The span carries the domain, record type and resolver as attributes, and
// the normalized answers and outcome as span-only details. Record values are
// deliberately kept out of metric labels.
func (i *Instruments) Lookup(ctx context.Context, r *Resolver, domain, recordType string) Result {
	var res Result
	if i == nil {
		return r.Lookup(ctx, domain, recordType)
	}

	ctx, span := i.startSpan(ctx, domain, recordType, r.Server())
	defer span.End()

	res = r.Lookup(ctx, domain, recordType)

	resultLabel := string(res.Status)
	span.SetAttributes(attribute.String("dns.result", resultLabel))
	if res.Status == StatusError {
		span.RecordError(res.Err)
		span.SetStatus(codes.Error, "lookup failed")
	}
	if len(res.Records) > 0 {
		span.SetAttributes(attribute.StringSlice("dns.records", res.Records))
	} else {
		span.SetAttributes(attribute.Int("dns.records.count", 0))
	}
	if i.checks != nil {
		i.checks.Add(ctx, 1, metric.WithAttributes(
			attribute.String("domain", normalizeName(domain)),
			attribute.String("record_type", recordType),
			attribute.String("result", resultLabel),
		))
	}
	return res
}

func (i *Instruments) startSpan(ctx context.Context, domain, recordType, resolver string) (context.Context, trace.Span) {
	if i.tracer == nil {
		return ctx, trace.SpanFromContext(ctx)
	}
	attrs := []attribute.KeyValue{
		attribute.String("dns.domain", normalizeName(domain)),
		attribute.String("dns.record_type", recordType),
		attribute.String("dns.resolver", resolver),
	}
	return i.tracer.Start(ctx, SpanLookup, trace.WithAttributes(attrs...))
}
