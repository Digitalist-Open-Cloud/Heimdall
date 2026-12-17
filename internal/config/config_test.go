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
    cname_target: www.example.com
    allowed_ips: [203.0.113.10]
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
			name: "missing url",
			yaml: "domains:\n  - name: e.com\n    record_types: [A]\n",
			want: "url: must not be empty",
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
