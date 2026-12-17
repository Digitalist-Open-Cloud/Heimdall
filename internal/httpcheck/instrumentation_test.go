package httpcheck

import (
	"context"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel"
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

	// The HTTP client span is created by otelhttp from the global providers,
	// so install the test providers globally for the duration of the test.
	prevTP, prevMP := otel.GetTracerProvider(), otel.GetMeterProvider()
	otel.SetTracerProvider(tp)
	otel.SetMeterProvider(mp)
	t.Cleanup(func() {
		otel.SetTracerProvider(prevTP)
		otel.SetMeterProvider(prevMP)
	})
	return newInstruments(tp, mp), rec, reader
}

func spansNamed(spans []sdktrace.ReadOnlySpan, name string) []sdktrace.ReadOnlySpan {
	var out []sdktrace.ReadOnlySpan
	for _, s := range spans {
		if s.Name() == name {
			out = append(out, s)
		}
	}
	return out
}

func attrValue(attrs []attribute.KeyValue, key string) (attribute.Value, bool) {
	for _, a := range attrs {
		if string(a.Key) == key {
			return a.Value, true
		}
	}
	return attribute.Value{}, false
}

func TestInstrumentsReachableHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	inst, rec, reader := newTestInstruments(t)
	checker := New(Options{Timeout: 2 * time.Second, ExpectedStatus: []int{200}, FollowRedirects: true})
	res := inst.Check(context.Background(), checker, "example.com", srv.URL, time.Now())
	if !res.Reachable {
		t.Fatalf("Check = %+v, want reachable", res)
	}

	spans := rec.Ended()
	if got := spansNamed(spans, SpanHTTPCheck); len(got) != 1 {
		t.Errorf("otelhttp spans = %d, want 1 (all spans: %v)", len(got), spans)
	}
	if got := spansNamed(spans, SpanTLSCheck); len(got) != 1 {
		t.Errorf("tls.check spans = %d, want 1", len(got))
	}

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatalf("Collect: %v", err)
	}
	reachable := findGauge[int64](t, rm, MetricReachable)
	if len(reachable) != 1 {
		t.Fatalf("reachable datapoints = %d, want 1", len(reachable))
	}
	dp := reachable[0]
	if dp.Value != 1 {
		t.Errorf("dns_watch_reachable = %d, want 1", dp.Value)
	}
	labels := labelsOf(dp.Attributes)
	if labels["domain"] != "example.com" || labels["result"] != "reachable" || labels["error_kind"] != "" {
		t.Errorf("labels = %v", labels)
	}
	if got := findGauge[float64](t, rm, MetricTLSExpiryDays); len(got) != 0 {
		t.Errorf("tls expiry gauge = %d points, want none for plain HTTP", len(got))
	}
}

func TestInstrumentsUnreachableStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	inst, rec, reader := newTestInstruments(t)
	checker := New(Options{Timeout: 2 * time.Second, ExpectedStatus: []int{200}})
	res := inst.Check(context.Background(), checker, "example.com", srv.URL, time.Now())
	if res.Reachable {
		t.Fatalf("Check = %+v, want unreachable", res)
	}

	if got := spansNamed(rec.Ended(), SpanHTTPCheck); len(got) != 1 {
		t.Errorf("otelhttp spans = %d, want 1", len(got))
	}

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatalf("Collect: %v", err)
	}
	reachable := findGauge[int64](t, rm, MetricReachable)
	if len(reachable) != 1 || reachable[0].Value != 0 {
		t.Fatalf("dns_watch_reachable = %+v, want one point with value 0", reachable)
	}
	labels := labelsOf(reachable[0].Attributes)
	if labels["result"] != "unreachable" || labels["error_kind"] != "status" {
		t.Errorf("labels = %v, want result=unreachable error_kind=status", labels)
	}
}

func TestInstrumentsTLSCertificateMetrics(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())

	inst, rec, reader := newTestInstruments(t)
	checker := New(Options{Timeout: 2 * time.Second, ExpectedStatus: []int{200}, RootCAs: pool})
	res := inst.Check(context.Background(), checker, "example.com", srv.URL, time.Now())
	if !res.Reachable || res.Cert == nil {
		t.Fatalf("Check = %+v, want reachable with a certificate", res)
	}

	tlsSpans := spansNamed(rec.Ended(), SpanTLSCheck)
	if len(tlsSpans) != 1 {
		t.Fatalf("tls.check spans = %d, want 1", len(tlsSpans))
	}
	if v, ok := attrValue(tlsSpans[0].Attributes(), "tls.expires_in_days"); !ok || v.AsFloat64() <= 0 {
		t.Errorf("tls.expires_in_days = %v, want a positive number of days", v)
	}

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatalf("Collect: %v", err)
	}
	points := findGauge[float64](t, rm, MetricTLSExpiryDays)
	if len(points) != 1 {
		t.Fatalf("tls expiry datapoints = %d, want 1", len(points))
	}
	if points[0].Value <= 0 {
		t.Errorf("dns_watch_tls_expiry_days = %v, want > 0", points[0].Value)
	}
	if labels := labelsOf(points[0].Attributes); labels["domain"] != "example.com" {
		t.Errorf("labels = %v", labels)
	}
}

func TestInstrumentsAuthNeverAppearsInTelemetry(t *testing.T) {
	const secret = "super-secret-token-123"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+secret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	inst, rec, reader := newTestInstruments(t)
	checker := New(Options{Timeout: 2 * time.Second, ExpectedStatus: []int{200}})
	res := inst.CheckProbe(context.Background(), checker, "example.com", srv.URL, time.Now(),
		Probe{Auth: &Auth{Type: "bearer", Token: secret}})
	if !res.Reachable {
		t.Fatalf("CheckProbe = %+v, want reachable", res)
	}

	for _, span := range rec.Ended() {
		for _, a := range span.Attributes() {
			if strings.Contains(a.Value.Emit(), secret) {
				t.Errorf("span %q attribute %q leaks the secret: %v", span.Name(), a.Key, a.Value)
			}
		}
		tlsSpan := span.Name() == SpanTLSCheck
		if tlsSpan {
			if v, ok := attrValue(span.Attributes(), "http.auth_configured"); !ok || !v.AsBool() {
				t.Errorf("http.auth_configured = %v, want true", v)
			}
		}
	}

	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			g, ok := m.Data.(metricdata.Gauge[int64])
			if !ok {
				continue
			}
			for _, dp := range g.DataPoints {
				for _, a := range dp.Attributes.ToSlice() {
					if strings.Contains(a.Value.AsString(), secret) {
						t.Errorf("metric %q label %q leaks the secret", m.Name, a.Key)
					}
				}
			}
		}
	}
}

func TestInstrumentsRecordsFailureStage(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		<-release
	}))
	defer func() {
		close(release)
		srv.Close()
	}()

	inst, rec, _ := newTestInstruments(t)
	checker := New(Options{Timeout: 100 * time.Millisecond, ExpectedStatus: []int{200}})
	res := inst.Check(context.Background(), checker, "example.com", srv.URL, time.Now())
	if res.ErrorKind != ErrTimeout || res.Stage != StageResponse {
		t.Fatalf("Check = %+v, want timeout at response stage", res)
	}
	tlsSpans := spansNamed(rec.Ended(), SpanTLSCheck)
	if len(tlsSpans) != 1 {
		t.Fatalf("tls.check spans = %d, want 1", len(tlsSpans))
	}
	if v, ok := attrValue(tlsSpans[0].Attributes(), "http.failure_stage"); !ok || v.AsString() != string(StageResponse) {
		t.Errorf("http.failure_stage = %v, want %q", v, StageResponse)
	}
}

func TestInstrumentsNil(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	var inst *Instruments
	checker := New(Options{Timeout: 2 * time.Second, ExpectedStatus: []int{200}})
	if res := inst.Check(context.Background(), checker, "example.com", srv.URL, time.Now()); !res.Reachable {
		t.Fatalf("Check = %+v, want reachable", res)
	}
}

func labelsOf(set attribute.Set) map[string]string {
	out := make(map[string]string)
	for _, a := range set.ToSlice() {
		out[string(a.Key)] = a.Value.AsString()
	}
	return out
}

func findGauge[N int64 | float64](t *testing.T, rm metricdata.ResourceMetrics, name string) []metricdata.DataPoint[N] {
	t.Helper()
	var out []metricdata.DataPoint[N]
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != name {
				continue
			}
			g, ok := m.Data.(metricdata.Gauge[N])
			if !ok {
				t.Fatalf("metric %s has data %T, want Gauge", name, m.Data)
			}
			out = append(out, g.DataPoints...)
		}
	}
	return out
}
