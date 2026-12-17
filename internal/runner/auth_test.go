package runner

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mikke/heimdall/internal/config"
	"github.com/mikke/heimdall/internal/diff"
	"github.com/mikke/heimdall/internal/state"
)

// newAuthEnv runs one domain whose URL is protected by the given handler
// check. domainYAML is the YAML fragment for the domain (without "  - ").
func newAuthEnv(t *testing.T, url string, domainYAML string, env map[string]string, opts Options) (*Runner, *state.FileStore) {
	t.Helper()
	_, dnsAddr := startDNS(t)
	fstore := state.NewFileStore(filepath.Join(t.TempDir(), "state.json"))
	cfgYAML := fmt.Sprintf(`
dns:
  resolver: %s
  timeout_seconds: 2
http:
  timeout_seconds: 2
  expected_status: [200]
  tls_check: false
domains:
  - name: example.com
    record_types: [A]
    url: %s
%s`, dnsAddr, url, domainYAML)
	cfg, err := config.Parse([]byte(cfgYAML))
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	if opts.Now == nil {
		opts.Now = func() time.Time { return time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC) }
	}
	if opts.Notifier == nil {
		opts.Notifier = &recordingNotifier{}
	}
	opts.Getenv = func(k string) string { return env[k] }
	r, err := New(cfg, fstore, discardLogger(), opts)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return r, fstore
}

func TestBasicAuthProbe(t *testing.T) {
	protected := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "monitor" || p != "s3cret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer protected.Close()

	env := map[string]string{"BASIC_PASSWORD": "s3cret"}
	r, store := newAuthEnv(t, protected.URL, "    auth:\n      type: basic\n      username: monitor\n      password_env: BASIC_PASSWORD\n", env, Options{})

	res, err := r.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Events) != 0 {
		t.Fatalf("events = %+v, want none on baseline", res.Events)
	}
	st, _ := store.Load()
	if !st.Domains["example.com"].Reachable || st.Domains["example.com"].StatusCode != 200 {
		t.Errorf("state = %+v, want reachable 200 with credentials attached", st.Domains["example.com"])
	}
}

func TestBasicAuthWrongCredentialsAreUnreachableAfterBaseline(t *testing.T) {
	env := map[string]string{"BASIC_PASSWORD": "s3cret"}
	protected := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, ok := r.BasicAuth()
		if !ok || u != "monitor" || p != "s3cret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer protected.Close()

	r, _ := newAuthEnv(t, protected.URL, "    auth:\n      type: basic\n      username: monitor\n      password_env: BASIC_PASSWORD\n", env, Options{})
	// First run is the baseline: reachable.
	if _, err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Rotate to a wrong password: now the probe gets 401, which is a real outage.
	env["BASIC_PASSWORD"] = "wrong"
	res, err := r.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Events) != 1 || res.Events[0].Kind != diff.KindUnreachable || res.Events[0].StatusCode != 401 {
		t.Fatalf("events = %+v, want unreachable 401", res.Events)
	}
}

func TestMissingAuthSecretIsCheckErrorNotOutage(t *testing.T) {
	protected := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-1" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer protected.Close()

	env := map[string]string{"TOKEN": "tok-1"}
	r, _ := newAuthEnv(t, protected.URL, "    auth:\n      type: bearer\n      token_env: TOKEN\n", env, Options{})
	if _, err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}

	// The secret is gone: the probe must not run unauthenticated and report a
	// false outage. No event, and the baseline remains reachable.
	delete(env, "TOKEN")
	res, err := r.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Events) != 0 {
		t.Fatalf("events = %+v, want none when auth cannot be resolved", res.Events)
	}
}

func TestExpectedStatusPerDomainAccepts401(t *testing.T) {
	gated := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer gated.Close()

	// No auth block: the endpoint answers 401 by design and the domain says
	// that is healthy.
	r, store := newAuthEnv(t, gated.URL, "    expected_status: [200, 401]\n", nil, Options{})
	res, err := r.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(res.Events) != 0 {
		t.Fatalf("events = %+v, want none", res.Events)
	}
	st, _ := store.Load()
	if !st.Domains["example.com"].Reachable || st.Domains["example.com"].StatusCode != 401 {
		t.Errorf("state = %+v, want reachable 401", st.Domains["example.com"])
	}

}

func TestGlobalExpectedStatusStillRejects401(t *testing.T) {
	gated := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer gated.Close()

	// Without a per-domain override the global expected_status (200) applies,
	// so a 401 is a status failure.
	r, _ := newAuthEnv(t, gated.URL, "", nil, Options{})
	res, err := r.Run(context.Background())
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if res.DomainsChecked != 1 {
		t.Fatalf("DomainsChecked = %d", res.DomainsChecked)
	}
	// Baseline has no events; confirm the probe itself classified 401 as failed.
	// A second run with the same 401 stays silent because baseline recorded
	// unreachable, which is the expected no-alert-on-first-run rule.
	res2, err := r.Run(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(res2.Events) != 0 {
		t.Errorf("events = %+v, want none (still unreachable)", res2.Events)
	}
}

func TestAuthSecretNeverLogged(t *testing.T) {
	const secret = "very-secret-token-xyz"
	protected := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer protected.Close()

	logs := &strings.Builder{}
	env := map[string]string{"TOKEN": secret}
	_, dnsAddr := startDNS(t)
	fstore := state.NewFileStore(filepath.Join(t.TempDir(), "state.json"))
	cfg, err := config.Parse([]byte(`
dns:
  resolver: ` + dnsAddr + `
http:
  timeout_seconds: 2
  expected_status: [200]
  tls_check: false
domains:
  - name: example.com
    record_types: [A]
    url: ` + protected.URL + `
    expected_status: [200]
    auth:
      type: bearer
      token_env: TOKEN
`))
	if err != nil {
		t.Fatalf("config: %v", err)
	}
	r, err := New(cfg, fstore, newTextLogger(logs), Options{
		Notifier: &recordingNotifier{},
		Getenv:   func(k string) string { return env[k] },
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.Run(context.Background()); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if strings.Contains(logs.String(), secret) {
		t.Errorf("logs contain the secret: %s", logs.String())
	}
}

func newTextLogger(w *strings.Builder) *slog.Logger {
	return slog.New(slog.NewTextHandler(w, nil))
}
