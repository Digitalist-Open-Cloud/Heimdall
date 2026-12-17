package config

import (
	"errors"
	"strings"
	"testing"
	"time"
)

const validYAML = `
interval_minutes: 5
state_file: /var/lib/heimdall/state.json
slack:
  webhook_url_env: SLACK_WEBHOOK_URL
domains:
  - name: example.com
    record_types: [A, AAAA, CNAME]
    url: https://example.com/
`

func TestParseValid(t *testing.T) {
	cfg, err := Parse([]byte(validYAML))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.IntervalMinutes != 5 {
		t.Errorf("IntervalMinutes = %d, want 5", cfg.IntervalMinutes)
	}
	if len(cfg.Domains) != 1 || cfg.Domains[0].Name != "example.com" {
		t.Fatalf("Domains = %+v", cfg.Domains)
	}
	if got := cfg.HTTP.Timeout(); got != 10*time.Second {
		t.Errorf("HTTP.Timeout() = %v, want 10s", got)
	}
	if !*cfg.HTTP.TLSCheck {
		t.Error("TLSCheck = false, want true by default")
	}
	if !*cfg.HTTP.FollowRedirects {
		t.Error("FollowRedirects = false, want true by default")
	}
	if cfg.HTTP.TLSWarnDays != DefaultTLSWarnDays {
		t.Errorf("TLSWarnDays = %d, want %d", cfg.HTTP.TLSWarnDays, DefaultTLSWarnDays)
	}
	if cfg.Slack.WebhookURLEnv != "SLACK_WEBHOOK_URL" {
		t.Errorf("WebhookURLEnv = %q", cfg.Slack.WebhookURLEnv)
	}
}

func TestParseDefaults(t *testing.T) {
	cfg, err := Parse([]byte(`
domains:
  - name: example.com
    record_types: [A]
    url: https://example.com/
`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.IntervalMinutes != DefaultIntervalMinutes {
		t.Errorf("IntervalMinutes = %d, want %d", cfg.IntervalMinutes, DefaultIntervalMinutes)
	}
	if cfg.StateFile != DefaultStateFile {
		t.Errorf("StateFile = %q", cfg.StateFile)
	}
	if cfg.LogLevel != "info" {
		t.Errorf("LogLevel = %q", cfg.LogLevel)
	}
	if len(cfg.HTTP.ExpectedStatus) != 4 {
		t.Errorf("ExpectedStatus = %v, want default [200 204 301 302]", cfg.HTTP.ExpectedStatus)
	}
	if cfg.HTTP.TimeoutSeconds != 10 {
		t.Errorf("TimeoutSeconds = %d", cfg.HTTP.TimeoutSeconds)
	}
	if cfg.DNS.Resolver != DefaultResolver {
		t.Errorf("DNS.Resolver = %q, want %q", cfg.DNS.Resolver, DefaultResolver)
	}
	if cfg.DNS.TimeoutSeconds != DefaultResolverTimeoutSecs {
		t.Errorf("DNS.TimeoutSeconds = %d, want %d", cfg.DNS.TimeoutSeconds, DefaultResolverTimeoutSecs)
	}
}

func TestParseURLOptional(t *testing.T) {
	cfg, err := Parse([]byte(`
domains:
  - name: dns-only.example.com
    record_types: [A, AAAA]
  - name: probed.example.com
    record_types: [A]
    url: https://probed.example.com/
`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if len(cfg.Domains) != 2 {
		t.Fatalf("Domains = %d, want 2", len(cfg.Domains))
	}
	if cfg.Domains[0].URL != "" || cfg.Domains[0].ProbesReachability() {
		t.Errorf("dns-only domain = %+v, want no probe", cfg.Domains[0])
	}
	if !cfg.Domains[1].ProbesReachability() {
		t.Errorf("probed domain = %+v, want probe enabled", cfg.Domains[1])
	}
}

func TestParseAuthValid(t *testing.T) {
	cfg, err := Parse([]byte(`
domains:
  - name: basic.example.com
    record_types: [A]
    url: https://basic.example.com/
    auth:
      type: basic
      username: monitor
      password_env: BASIC_PASSWORD
  - name: bearer.example.com
    record_types: [A]
    url: https://bearer.example.com/
    auth:
      type: bearer
      token_env: BEARER_TOKEN
    expected_status: [200, 401]
  - name: header.example.com
    record_types: [A]
    url: https://header.example.com/
    auth:
      type: header
      header: X-Api-Key
      value_env: API_KEY
`))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.Domains[0].Auth.Type != AuthBasic || cfg.Domains[0].Auth.PasswordEnv != "BASIC_PASSWORD" {
		t.Errorf("basic auth = %+v", cfg.Domains[0].Auth)
	}
	if cfg.Domains[1].Auth.TokenEnv != "BEARER_TOKEN" {
		t.Errorf("bearer auth = %+v", cfg.Domains[1].Auth)
	}
	if got := cfg.Domains[1].ExpectedStatusFor(cfg.HTTP.ExpectedStatus); len(got) != 2 || got[1] != 401 {
		t.Errorf("ExpectedStatusFor = %v, want per-domain [200 401]", got)
	}
	if got := cfg.Domains[0].ExpectedStatusFor(cfg.HTTP.ExpectedStatus); len(got) != 4 {
		t.Errorf("ExpectedStatusFor = %v, want global default", got)
	}
	if cfg.Domains[2].Auth.Header != "X-Api-Key" || cfg.Domains[2].Auth.ValueEnv != "API_KEY" {
		t.Errorf("header auth = %+v", cfg.Domains[2].Auth)
	}
}

func TestParseAuthInvalid(t *testing.T) {
	tests := []struct {
		name string
		auth string
		want string
	}{
		{"unknown type", "type: digest", `unsupported type "digest"`},
		{"basic empty", "type: basic", "needs a username or a password_env"},
		{"basic with token_env", "type: basic\n      username: u\n      token_env: T", "does not use token_env"},
		{"bearer without token_env", "type: bearer", "needs token_env"},
		{"bearer with username", "type: bearer\n      token_env: T\n      username: u", "does not use username"},
		{"header without header", "type: header\n      value_env: V", "needs header"},
		{"header without value_env", "type: header\n      header: X-Key", "needs value_env"},
		{"header bad chars", "type: header\n      header: \"X-Key: oops\"\n      value_env: V", "invalid characters"},
		{"header with token_env", "type: header\n      header: X-Key\n      value_env: V\n      token_env: T", "does not use"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			yaml := "domains:\n  - name: e.com\n    record_types: [A]\n    url: https://e.com/\n    auth:\n      " + tt.auth + "\n"
			_, err := Parse([]byte(yaml))
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestParseExpectedStatusCodeRange(t *testing.T) {
	_, err := Parse([]byte("domains:\n  - name: e.com\n    record_types: [A]\n    url: https://e.com/\n    expected_status: [99]\n"))
	if err == nil || !strings.Contains(err.Error(), "not an HTTP status code") {
		t.Fatalf("error = %v, want status code range error", err)
	}
}

func TestResolveAuth(t *testing.T) {
	env := map[string]string{"PW": "s3cret", "TOK": "tok-1", "KEY": "k-1"}
	getenv := func(k string) string { return env[k] }

	domain := func(auth *Auth) Domain {
		return Domain{Name: "e.com", Auth: auth, RecordTypes: []string{"A"}, URL: "https://e.com/"}
	}

	got, err := domain(&Auth{Type: AuthBasic, Username: "monitor", PasswordEnv: "PW"}).ResolveAuth(getenv)
	if err != nil || got.Password != "s3cret" || got.Username != "monitor" {
		t.Errorf("basic = %+v, %v", got, err)
	}
	got, err = domain(&Auth{Type: AuthBearer, TokenEnv: "TOK"}).ResolveAuth(getenv)
	if err != nil || got.Token != "tok-1" {
		t.Errorf("bearer = %+v, %v", got, err)
	}
	got, err = domain(&Auth{Type: AuthHeader, Header: "X-Key", ValueEnv: "KEY"}).ResolveAuth(getenv)
	if err != nil || got.Header != "X-Key" || got.Value != "k-1" {
		t.Errorf("header = %+v, %v", got, err)
	}

	// Named but unset secret is an error, not a silent unauthenticated probe.
	if _, err := domain(&Auth{Type: AuthBasic, Username: "monitor", PasswordEnv: "MISSING"}).ResolveAuth(getenv); err == nil {
		t.Error("unset password_env resolved without error")
	}
	if _, err := domain(&Auth{Type: AuthBearer, TokenEnv: "MISSING"}).ResolveAuth(getenv); err == nil {
		t.Error("unset token_env resolved without error")
	}
	if _, err := domain(&Auth{Type: AuthHeader, Header: "X-Key", ValueEnv: "MISSING"}).ResolveAuth(getenv); err == nil {
		t.Error("unset value_env resolved without error")
	}
	if got, err := domain(nil).ResolveAuth(getenv); err != nil || got != nil {
		t.Errorf("nil auth = %+v, %v, want nil", got, err)
	}
}

func TestParseCustomResolver(t *testing.T) {
	cfg, err := Parse([]byte("dns:\n  resolver: 9.9.9.9:53\n  timeout_seconds: 3\ndomains:\n  - name: e.com\n    record_types: [A]\n    url: https://e.com/\n"))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if cfg.DNS.Resolver != "9.9.9.9:53" || cfg.DNS.TimeoutSeconds != 3 {
		t.Errorf("DNS = %+v, want resolver 9.9.9.9:53 timeout 3", cfg.DNS)
	}
}

func TestParseInvalid(t *testing.T) {
	tests := []struct {
		name string
		yaml string
		want string // substring expected in the error
	}{
		{
			name: "no domains",
			yaml: "interval_minutes: 5\n",
			want: "at least one domain is required",
		},
		{
			name: "empty name",
			yaml: "domains:\n  - name: \"\"\n    record_types: [A]\n    url: https://e.com/\n",
			want: "name: must not be empty",
		},
		{
			name: "bad record type",
			yaml: "domains:\n  - name: e.com\n    record_types: [MX]\n    url: https://e.com/\n",
			want: `unsupported type "MX"`,
		},
		{
			name: "bad url scheme",
			yaml: "domains:\n  - name: e.com\n    record_types: [A]\n    url: ftp://e.com/\n",
			want: "scheme must be http or https",
		},
		{
			name: "invalid url",
			yaml: "domains:\n  - name: e.com\n    record_types: [A]\n    url: http://\n",
			want: "host must not be empty",
		},
		{
			name: "duplicate domain",
			yaml: "domains:\n  - name: e.com\n    record_types: [A]\n    url: https://e.com/\n  - name: E.COM.\n    record_types: [A]\n    url: https://e.com/\n",
			want: `duplicate domain "E.COM."`,
		},
		{
			name: "bad log level",
			yaml: "log_level: verbose\ndomains:\n  - name: e.com\n    record_types: [A]\n    url: https://e.com/\n",
			want: "log_level",
		},
		{
			name: "interval out of range",
			yaml: "interval_minutes: 9999\ndomains:\n  - name: e.com\n    record_types: [A]\n    url: https://e.com/\n",
			want: "interval_minutes",
		},
		{
			name: "no record types",
			yaml: "domains:\n  - name: e.com\n    url: https://e.com/\n",
			want: "record_types: at least one record type is required",
		},
		{
			name: "duplicate record type",
			yaml: "domains:\n  - name: e.com\n    record_types: [A, A, AAAA]\n    url: https://e.com/\n",
			want: `duplicate type "A"`,
		},
		{
			name: "bad resolver",
			yaml: "dns:\n  resolver: not-a-host-port\ndomains:\n  - name: e.com\n    record_types: [A]\n    url: https://e.com/\n",
			want: "dns.resolver",
		},
		{
			name: "bad resolver port",
			yaml: "dns:\n  resolver: 1.1.1.1:notaport\ndomains:\n  - name: e.com\n    record_types: [A]\n    url: https://e.com/\n",
			want: "dns.resolver",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.yaml))
			if err == nil {
				t.Fatalf("Parse succeeded, want error containing %q", tt.want)
			}
			if !errors.Is(err, ErrInvalid) {
				t.Errorf("error %v is not ErrInvalid", err)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %q does not contain %q", err.Error(), tt.want)
			}
		})
	}
}

func TestParseMalformedYAML(t *testing.T) {
	_, err := Parse([]byte("domains: [unclosed"))
	if err == nil {
		t.Fatal("Parse succeeded, want error")
	}
	if !errors.Is(err, ErrParseConfig) {
		t.Errorf("error %v is not ErrParseConfig", err)
	}
}

func TestValidateReportsMultipleProblems(t *testing.T) {
	_, err := Parse([]byte(`
log_level: nope
domains:
  - name: e.com
    record_types: [MX]
    url: not-a-url
`))
	if err == nil {
		t.Fatal("Parse succeeded, want error")
	}
	msg := err.Error()
	for _, want := range []string{"log_level", "unsupported type", "url"} {
		if !strings.Contains(msg, want) {
			t.Errorf("error %q does not mention %q", msg, want)
		}
	}
}
