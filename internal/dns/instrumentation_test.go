package dns

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

func newTestInstruments(t *testing.T) (*Instruments, *tracetest.SpanRecorder, *sdkmetric.ManualReader) {
	t.Helper()
	rec := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec))
	reader := sdkmetric.NewManualReader()
	mp := sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))
	return newInstruments(tp, mp), rec, reader
}

func attrValue(attrs []attribute.KeyValue, key string) (attribute.Value, bool) {
	for _, a := range attrs {
		if string(a.Key) == key {
			return a.Value, true
		}
	}
	return attribute.Value{}, false
}

func TestInstrumentsSpanAndMetricSuccess(t *testing.T) {
	addr := serve(t, replyWith(
		&dns.A{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP("203.0.113.10")},
		&dns.A{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP("203.0.113.20")},
	))
	r, _ := New(addr, 2*time.Second)
	inst, rec, reader := newTestInstruments(t)

	res := inst.Lookup(context.Background(), r, "Example.COM.", TypeA)
	if res.Status != StatusOK || len(res.Records) != 2 {
		t.Fatalf("Lookup = %+v", res)
	}

	spans := rec.Ended()
	if len(spans) != 1 {
		t.Fatalf("ended spans = %d, want 1", len(spans))
	}
	span := spans[0]
	if span.Name() != SpanLookup {
		t.Errorf("span name = %q, want %q", span.Name(), SpanLookup)
	}
	attrs := span.Attributes()
	if v, ok := attrValue(attrs, "dns.domain"); !ok || v.AsString() != "example.com" {
		t.Errorf("dns.domain = %v, want example.com", v)
	}
	if v, ok := attrValue(attrs, "dns.record_type"); !ok || v.AsString() != TypeA {
		t.Errorf("dns.record_type = %v", v)
	}
	if v, ok := attrValue(attrs, "dns.resolver"); !ok || v.AsString() != addr {
		t.Errorf("dns.resolver = %v", v)
	}
	if v, ok := attrValue(attrs, "dns.records"); !ok || len(v.AsStringSlice()) != 2 {
		t.Errorf("dns.records = %v, want 2 records", v)
	}
	if v, ok := attrValue(attrs, "dns.result"); !ok || v.AsString() != "ok" {
		t.Errorf("dns.result = %v, want ok", v)
	}

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatalf("Collect: %v", err)
	}
	found := false
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != MetricChecksTotal {
				continue
			}
			found = true
			sum, ok := m.Data.(metricdata.Sum[int64])
			if !ok || len(sum.DataPoints) != 1 {
				t.Fatalf("metric data = %#v", m.Data)
			}
			dp := sum.DataPoints[0]
			if dp.Value != 1 {
				t.Errorf("counter = %d, want 1", dp.Value)
			}
			labels := make(map[string]string)
			for _, a := range dp.Attributes.ToSlice() {
				labels[string(a.Key)] = a.Value.AsString()
			}
			if labels["domain"] != "example.com" || labels["record_type"] != "A" || labels["result"] != "ok" {
				t.Errorf("metric labels = %v", labels)
			}
		}
	}
	if !found {
		t.Fatalf("metric %s not recorded", MetricChecksTotal)
	}
}

func TestInstrumentsSpanAndMetricError(t *testing.T) {
	addr := serve(t, replyRcode(dns.RcodeServerFailure))
	r, _ := New(addr, 2*time.Second)
	inst, rec, _ := newTestInstruments(t)

	res := inst.Lookup(context.Background(), r, "example.com", TypeA)
	if res.Status != StatusError {
		t.Fatalf("Lookup = %+v, want error", res)
	}
	spans := rec.Ended()
	if len(spans) != 1 {
		t.Fatalf("ended spans = %d, want 1", len(spans))
	}
	if v, ok := attrValue(spans[0].Attributes(), "dns.result"); !ok || v.AsString() != string(StatusError) {
		t.Errorf("dns.result = %v, want error", v)
	}
	if len(spans[0].Events()) == 0 {
		t.Error("expected error event recorded on span")
	}
}

func TestInstrumentsNXDOMAINIsNotSpanError(t *testing.T) {
	addr := serve(t, replyRcode(dns.RcodeNameError))
	r, _ := New(addr, 2*time.Second)
	inst, rec, _ := newTestInstruments(t)

	res := inst.Lookup(context.Background(), r, "nope.example.com", TypeA)
	if res.Status != StatusNXDomain {
		t.Fatalf("Lookup = %+v, want nxdomain", res)
	}
	spans := rec.Ended()
	if len(spans) != 1 {
		t.Fatalf("ended spans = %d, want 1", len(spans))
	}
	if v, ok := attrValue(spans[0].Attributes(), "dns.result"); !ok || v.AsString() != "nxdomain" {
		t.Errorf("dns.result = %v, want nxdomain", v)
	}
}
