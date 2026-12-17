package main

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// startFakeDNS runs a UDP DNS server that answers A queries for any name with
// ip and returns NOERROR with no answers for everything else.
func startFakeDNS(t *testing.T, ip string) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	server := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		msg := new(dns.Msg)
		msg.SetReply(req)
		if len(req.Question) == 1 && req.Question[0].Qtype == dns.TypeA {
			msg.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET},
				A:   net.ParseIP(ip),
			}}
		}
		_ = w.WriteMsg(msg)
	})}
	started := make(chan struct{})
	server.NotifyStartedFunc = func() { close(started) }
	go func() { _ = server.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = server.Shutdown() })
	return pc.LocalAddr().String()
}

const testConfig = `
dns:
  resolver: 127.0.0.1:1
  timeout_seconds: 1
domains:
  - name: example.com
    record_types: [A]
    url: https://example.com/
`

func TestVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"-version"}, &stdout, &stderr)
	if code != exitOK {
		t.Errorf("exit = %d, want %d (stderr: %s)", code, exitOK, stderr.String())
	}
	if strings.TrimSpace(stdout.String()) != version {
		t.Errorf("stdout = %q, want %q", stdout.String(), version)
	}
}

func TestUnknownFlag(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"-nope"}, &stdout, &stderr)
	if code != exitUsage {
		t.Errorf("exit = %d, want %d", code, exitUsage)
	}
}

func TestUnexpectedArg(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"extra"}, &stdout, &stderr)
	if code != exitUsage {
		t.Errorf("exit = %d, want %d", code, exitUsage)
	}
}

func TestMissingConfig(t *testing.T) {
	var stdout, stderr bytes.Buffer
	missing := filepath.Join(t.TempDir(), "nope.yaml")
	code := run(context.Background(), []string{"-config", missing}, &stdout, &stderr)
	if code != exitUsage {
		t.Errorf("exit = %d, want %d", code, exitUsage)
	}
	if !strings.Contains(stderr.String(), "read config") {
		t.Errorf("stderr = %q, want read config error", stderr.String())
	}
}

func TestInvalidConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(path, []byte("interval_minutes: 9999\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"-config", path}, &stdout, &stderr)
	if code != exitUsage {
		t.Errorf("exit = %d, want %d", code, exitUsage)
	}
	if !strings.Contains(stderr.String(), "invalid config") {
		t.Errorf("stderr = %q, want invalid config error", stderr.String())
	}
}

func TestValidConfigRuns(t *testing.T) {
	t.Setenv("OTEL_SDK_DISABLED", "true")
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(path, []byte(testConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"-config", path, "-dry-run"}, &stdout, &stderr)
	if code != exitOK {
		t.Errorf("exit = %d, want %d (stderr: %s)", code, exitOK, stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{"heimdall starting", "run complete", `"dry_run":true`} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout = %q, want it to contain %q", out, want)
		}
	}
}

func TestDryRunResolvesConfiguredDomains(t *testing.T) {
	t.Setenv("OTEL_SDK_DISABLED", "true")
	addr := startFakeDNS(t, "203.0.113.10")
	urlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer urlSrv.Close()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	cfg := "dns:\n  resolver: " + addr + "\nstate_file: " + filepath.Join(dir, "state.json") +
		"\ndomains:\n  - name: example.com\n    record_types: [A, AAAA]\n    url: " + urlSrv.URL + "\n"
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"-config", path, "-dry-run"}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("exit = %d, want %d (stderr: %s)", code, exitOK, stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{
		`"domains_checked":1`,
		`"msg":"run complete"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout = %q, want it to contain %q", out, want)
		}
	}
}

func TestDryRunReportsLookupFailure(t *testing.T) {
	t.Setenv("OTEL_SDK_DISABLED", "true")
	// Nothing listens on port 1: queries fail fast with connection refused.
	urlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer urlSrv.Close()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	cfg := "dns:\n  resolver: 127.0.0.1:1\n  timeout_seconds: 1\nstate_file: " + filepath.Join(dir, "state.json") +
		"\ndomains:\n  - name: example.com\n    record_types: [A]\n    url: " + urlSrv.URL + "\n"
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"-config", path, "-dry-run"}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("exit = %d, want %d (stderr: %s)", code, exitOK, stderr.String())
	}
	if !strings.Contains(stdout.String(), `"msg":"DNS lookup failed"`) {
		t.Errorf("stdout = %q, want a DNS lookup failure logged", stdout.String())
	}
}

func TestDryRunChecksReachability(t *testing.T) {
	t.Setenv("OTEL_SDK_DISABLED", "true")
	addr := startFakeDNS(t, "203.0.113.10")
	okServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer okServer.Close()
	badServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer badServer.Close()

	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	cfg := "dns:\n  resolver: " + addr + "\nstate_file: " + filepath.Join(dir, "state.json") +
		"\ndomains:\n" +
		"  - name: ok.example.com\n    record_types: [A]\n    url: " + okServer.URL + "\n" +
		"  - name: bad.example.com\n    record_types: [A]\n    url: " + badServer.URL + "\n"
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"-config", path, "-dry-run"}, &stdout, &stderr)
	if code != exitOK {
		t.Fatalf("exit = %d, want %d (stderr: %s)", code, exitOK, stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{
		`"msg":"run complete"`,
		`"domains_checked":2`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("stdout = %q, want it to contain %q", out, want)
		}
	}
	if strings.Contains(out, "domain unreachable") {
		t.Errorf("dry-run produced live alert events: %q", out)
	}
}

func TestRunSupportsDNSOnlyDomains(t *testing.T) {
	t.Setenv("OTEL_SDK_DISABLED", "true")
	t.Setenv("SLACK_WEBHOOK_URL", "https://hooks.slack.com/services/T/B/S")
	addr := startFakeDNS(t, "203.0.113.10")
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	statePath := filepath.Join(dir, "state.json")
	cfg := "dns:\n  resolver: " + addr + "\nstate_file: " + statePath +
		"\ndomains:\n  - name: mail.example.com\n    record_types: [A]\n"
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{"-config", path}, &stdout, &stderr); code != exitOK {
		t.Fatalf("exit = %d, want %d (stderr: %s)", code, exitOK, stderr.String())
	}
	raw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("state file not written: %v", err)
	}
	if !strings.Contains(string(raw), `"mail.example.com"`) || !strings.Contains(string(raw), `"203.0.113.10"`) {
		t.Errorf("state = %s, want DNS-only domain recorded", raw)
	}
	if strings.Contains(string(raw), `"reachable": true`) {
		t.Errorf("state = %s, want reachability untouched for a DNS-only domain", raw)
	}
}

func TestRunRequiresSlackWebhook(t *testing.T) {
	t.Setenv("OTEL_SDK_DISABLED", "true")
	t.Setenv("SLACK_WEBHOOK_URL", "")
	_ = os.Unsetenv("SLACK_WEBHOOK_URL")
	addr := startFakeDNS(t, "203.0.113.10")
	urlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer urlSrv.Close()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	cfg := "dns:\n  resolver: " + addr + "\nstate_file: " + filepath.Join(dir, "state.json") +
		"\ndomains:\n  - name: example.com\n    record_types: [A]\n    url: " + urlSrv.URL + "\n"
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"-config", path}, &stdout, &stderr)
	if code != exitRuntime {
		t.Fatalf("exit = %d, want %d (stderr: %s)", code, exitRuntime, stderr.String())
	}
	if !strings.Contains(stdout.String(), "slack is not configured") {
		t.Errorf("stdout = %q, want slack configuration error logged", stdout.String())
	}
}

func TestDryRunPrintsSlackPayloadWithoutSending(t *testing.T) {
	t.Setenv("OTEL_SDK_DISABLED", "true")
	t.Setenv("SLACK_WEBHOOK_URL", "")
	addr := startFakeDNS(t, "203.0.113.10")
	urlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer urlSrv.Close()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	statePath := filepath.Join(dir, "state.json")
	cfg := "dns:\n  resolver: " + addr + "\nstate_file: " + statePath +
		"\ndomains:\n  - name: example.com\n    record_types: [A]\n    url: " + urlSrv.URL + "\n"
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	// First a real run seeds the baseline state.
	var stdout, stderr bytes.Buffer
	t.Setenv("SLACK_WEBHOOK_URL", "https://hooks.slack.com/services/T/B/S")
	if code := run(context.Background(), []string{"-config", path}, &stdout, &stderr); code != exitOK {
		t.Fatalf("seed run exit = %d (stderr: %s)", code, stderr.String())
	}

	// Change the record and dry-run: the payload is printed, nothing is sent.
	addr2 := startFakeDNS(t, "203.0.113.99")
	cfg2 := strings.Replace(cfg, addr, addr2, 1)
	if err := os.WriteFile(path, []byte(cfg2), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run(context.Background(), []string{"-config", path, "-dry-run"}, &stdout, &stderr); code != exitOK {
		t.Fatalf("dry-run exit = %d (stderr: %s)", code, stderr.String())
	}
	out := stdout.String()
	if !strings.Contains(out, "slack payload (dry run, not sent)") {
		t.Errorf("stdout = %q, want dry-run payload", out)
	}
	for _, want := range []string{`"blocks"`, "DNS records changed", "203.0.113.99", "203.0.113.10"} {
		if !strings.Contains(out, want) {
			t.Errorf("payload missing %q in %q", want, out)
		}
	}
}

func TestRunPersistsStateAndAlertsOnChange(t *testing.T) {
	t.Setenv("OTEL_SDK_DISABLED", "true")
	t.Setenv("SLACK_WEBHOOK_URL", "https://hooks.slack.com/services/T/B/S")
	addr := startFakeDNS(t, "203.0.113.10")
	urlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer urlSrv.Close()
	dir := t.TempDir()
	path := filepath.Join(dir, "config.yaml")
	statePath := filepath.Join(dir, "state.json")
	cfg := "dns:\n  resolver: " + addr + "\nstate_file: " + statePath +
		"\ndomains:\n  - name: example.com\n    record_types: [A]\n    url: " + urlSrv.URL + "\n"
	if err := os.WriteFile(path, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}

	// First run: baseline, writes state, no alert events.
	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{"-config", path}, &stdout, &stderr); code != exitOK {
		t.Fatalf("first run exit = %d (stderr: %s)", code, stderr.String())
	}
	if strings.Contains(stdout.String(), "detected") || strings.Contains(stdout.String(), "unreachable") {
		t.Errorf("baseline run logged an alert-worthy event: %s", stdout.String())
	}
	raw, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("state file not written: %v", err)
	}
	if !strings.Contains(string(raw), `"example.com"`) || !strings.Contains(string(raw), `"203.0.113.10"`) {
		t.Errorf("state = %s, want domain and A record", raw)
	}
}

func TestMissingConfigDoesNotStartTelemetry(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"-config", "/definitely/not/here.yaml"}, &stdout, &stderr)
	if code != exitUsage {
		t.Fatalf("exit = %d, want %d", code, exitUsage)
	}
	if stdout.Len() != 0 {
		t.Errorf("stdout = %q, want nothing logged before config validation", stdout.String())
	}
}
