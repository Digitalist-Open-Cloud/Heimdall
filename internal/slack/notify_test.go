package slack

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/trace"

	"github.com/mikke/heimdall/internal/diff"
)

var t0 = time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

func newTestServer(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	t.Cleanup(srv.Close)
	return srv
}

// clientFor points a Client at an httptest TLS server.
func clientFor(t *testing.T, srv *httptest.Server) *Client {
	t.Helper()
	c, err := NewClient(srv.URL+"/services/T00/B00/secret", "")
	if err != nil {
		t.Fatal(err)
	}
	c.httpClient.Transport = srv.Client().Transport
	return c
}

func TestNewClientValidation(t *testing.T) {
	if _, err := NewClient("", ""); err == nil {
		t.Error("empty webhook accepted")
	}
	if _, err := NewClient("http://hooks.slack.com/x", ""); err == nil {
		t.Error("plain http webhook accepted")
	}
	if _, err := NewFromConfig("WEBHOOK", "", func(string) string { return "" }); err == nil {
		t.Error("unset env accepted")
	}
	if _, err := NewFromConfig("WEBHOOK", "", func(string) string { return "https://hooks.slack.com/x" }); err != nil {
		t.Errorf("valid env rejected: %v", err)
	}
}

func TestNotifySendsOneMessageWithAllDomains(t *testing.T) {
	var got []Payload
	srv := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != "application/json" {
			t.Errorf("request = %s %s, headers %v", r.Method, r.URL, r.Header)
		}
		var p Payload
		if err := json.NewDecoder(r.Body).Decode(&p); err != nil {
			t.Errorf("decode payload: %v", err)
		}
		got = append(got, p)
		_, _ = io.WriteString(w, "ok")
	})
	c := clientFor(t, srv)

	events := []diff.Event{
		{Kind: diff.KindDNSChange, Domain: "a.example.com", At: t0, Records: []diff.RecordChange{
			{Type: "A", Added: []string{"203.0.113.99"}, Removed: []string{"203.0.113.10"}},
		}},
		{Kind: diff.KindUnreachable, Domain: "b.example.com", At: t0, StatusCode: 503, ErrorKind: "status", ErrorText: "unexpected status 503"},
		{Kind: diff.KindDNSChange, Domain: "a.example.com", At: t0, Records: []diff.RecordChange{
			{Type: "AAAA", Added: []string{"2001:db8::9"}, Removed: []string{}},
		}},
	}
	if err := c.Notify(context.Background(), events); err != nil {
		t.Fatalf("Notify: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("webhook calls = %d, want 1", len(got))
	}
	p := got[0]
	if !strings.Contains(p.Text, "2 domains changed") {
		t.Errorf("Text = %q", p.Text)
	}
	// Two domain sections plus the context footer.
	if len(p.Blocks) != 3 {
		t.Fatalf("blocks = %d, want 3: %+v", len(p.Blocks), p.Blocks)
	}
	if p.Blocks[0].Text == nil || !strings.Contains(p.Blocks[0].Text.Text, "*a.example.com*") {
		t.Errorf("first section = %+v", p.Blocks[0])
	}
	first := p.Blocks[0].Text.Text
	for _, want := range []string{"DNS records changed", "`+203.0.113.99`", "`-203.0.113.10`", "`+2001:db8::9`"} {
		if !strings.Contains(first, want) {
			t.Errorf("first section %q missing %q", first, want)
		}
	}
	if second := p.Blocks[1].Text.Text; !strings.Contains(second, "Unreachable") || !strings.Contains(second, "HTTP 503") {
		t.Errorf("second section = %q", second)
	}
	if p.Blocks[2].Type != "context" || !strings.Contains(p.Blocks[2].Elements[0].Text, "Heimdall") {
		t.Errorf("footer = %+v", p.Blocks[2])
	}
	if p.Channel != "" {
		t.Errorf("Channel = %q, want empty (webhook default)", p.Channel)
	}
}

func TestNotifyIncludesChannelAndTraceID(t *testing.T) {
	var got Payload
	srv := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = io.WriteString(w, "ok")
	})
	c := clientFor(t, srv)
	c.channel = "#ops-alerts"

	traceID, _ := trace.TraceIDFromHex("0102030405060708090a0b0c0d0e0f10")
	spanID, _ := trace.SpanIDFromHex("0102030405060708")
	ctx := trace.ContextWithSpanContext(context.Background(), trace.NewSpanContext(trace.SpanContextConfig{
		TraceID: traceID, SpanID: spanID, TraceFlags: trace.FlagsSampled,
	}))

	events := []diff.Event{{Kind: diff.KindRecovered, Domain: "example.com", At: t0, StatusCode: 200}}
	if err := c.Notify(ctx, events); err != nil {
		t.Fatalf("Notify: %v", err)
	}
	if got.Channel != "#ops-alerts" {
		t.Errorf("Channel = %q", got.Channel)
	}
	footer := got.Blocks[len(got.Blocks)-1].Elements[0].Text
	if !strings.Contains(footer, "trace `0102030405060708090a0b0c0d0e0f10`") {
		t.Errorf("footer = %q, want trace id", footer)
	}
}

func TestNotifySkipsTraceIDWhenUnsampled(t *testing.T) {
	var got Payload
	srv := newTestServer(t, func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		_, _ = io.WriteString(w, "ok")
	})
	c := clientFor(t, srv)
	events := []diff.Event{{Kind: diff.KindRecovered, Domain: "example.com", At: t0}}
	if err := c.Notify(context.Background(), events); err != nil {
		t.Fatal(err)
	}
	footer := got.Blocks[len(got.Blocks)-1].Elements[0].Text
	if strings.Contains(footer, "trace") {
		t.Errorf("footer = %q, want no trace id without a span", footer)
	}
}

func TestNotifyRendersAllEventKinds(t *testing.T) {
	notAfter := t0.Add(72 * time.Hour)
	p := BuildPayload([]diff.Event{
		{Kind: diff.KindTLSExpiring, Domain: "example.com", At: t0, TLSExpiresInDays: 3, TLSNotAfter: notAfter},
		{Kind: diff.KindTLSExpired, Domain: "example.com", At: t0, TLSExpiresInDays: -1, TLSNotAfter: notAfter},
	}, "", "")
	body := p.Blocks[0].Text.Text
	for _, want := range []string{"TLS certificate expires in 3.0 days", "TLS certificate expired"} {
		if !strings.Contains(body, want) {
			t.Errorf("body = %q, missing %q", body, want)
		}
	}
}

func TestNotifyEmptyEventsNoRequest(t *testing.T) {
	calls := 0
	srv := newTestServer(t, func(w http.ResponseWriter, _ *http.Request) { calls++ })
	c := clientFor(t, srv)
	if err := c.Notify(context.Background(), nil); err != nil {
		t.Fatalf("Notify: %v", err)
	}
	if calls != 0 {
		t.Errorf("webhook called %d times for no events", calls)
	}
}

func TestNotifyHTTPErrorStatus(t *testing.T) {
	srv := newTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, "boom")
	})
	c := clientFor(t, srv)
	err := c.Notify(context.Background(), []diff.Event{{Kind: diff.KindRecovered, Domain: "e.com", At: t0}})
	if err == nil || !strings.Contains(err.Error(), "status 500") {
		t.Fatalf("Notify error = %v, want status 500", err)
	}
}

func TestNotifyRejectedBodyPhrase(t *testing.T) {
	srv := newTestServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "channel_not_found")
	})
	c := clientFor(t, srv)
	err := c.Notify(context.Background(), []diff.Event{{Kind: diff.KindRecovered, Domain: "e.com", At: t0}})
	if err == nil || !strings.Contains(err.Error(), "rejected") {
		t.Fatalf("Notify error = %v, want rejection", err)
	}
}

func TestNotifyTransportErrorDoesNotLeakWebhookURL(t *testing.T) {
	srv := newTestServer(t, func(w http.ResponseWriter, _ *http.Request) {})
	srv.Close() // force a connection error
	c, err := NewClient(srv.URL+"/services/T00/B00/secret-path", "")
	if err != nil {
		t.Fatal(err)
	}
	c.httpClient.Transport = srv.Client().Transport
	err = c.Notify(context.Background(), []diff.Event{{Kind: diff.KindRecovered, Domain: "e.com", At: t0}})
	if err == nil {
		t.Fatal("Notify succeeded against a closed server")
	}
	if strings.Contains(err.Error(), "secret-path") {
		t.Errorf("error leaks the webhook URL secret: %v", err)
	}
	var uerr *url.Error
	if errors.As(err, &uerr) && strings.Contains(uerr.URL, "secret-path") {
		t.Errorf("error chain still contains the webhook URL: %v", err)
	}
}
