// Package config loads and validates the Heimdall configuration file.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Default values applied when the configuration file leaves a field unset.
const (
	DefaultIntervalMinutes  = 5
	DefaultHTTPTimeoutSecs  = 10
	DefaultTLSWarnDays      = 14
	DefaultLogLevel         = "info"
	DefaultStateFile        = "/var/lib/heimdall/state.json"
)

// Config is the top-level configuration for a Heimdall run.
type Config struct {
	IntervalMinutes int         `yaml:"interval_minutes"`
	StateFile       string      `yaml:"state_file"`
	LogLevel        string      `yaml:"log_level"`
	Slack           SlackConfig `yaml:"slack"`
	HTTP            HTTPConfig  `yaml:"http"`
	Domains         []Domain    `yaml:"domains"`
}

// SlackConfig controls how alerts are delivered to Slack.
type SlackConfig struct {
	// WebhookURLEnv names the environment variable that holds the incoming
	// webhook URL. The URL itself is never stored in the config file.
	WebhookURLEnv string `yaml:"webhook_url_env"`
	Channel       string `yaml:"channel"`
}

// HTTPConfig controls the reachability and TLS checks.
type HTTPConfig struct {
	TimeoutSeconds  int      `yaml:"timeout_seconds"`
	ExpectedStatus  []int    `yaml:"expected_status"`
	FollowRedirects *bool    `yaml:"follow_redirects"`
	TLSCheck        *bool    `yaml:"tls_check"`
	TLSWarnDays     int      `yaml:"tls_warn_days"`
	UserAgent       string   `yaml:"user_agent"`
}

// Domain describes what to watch for a single DNS name: its records and,
// optionally, the URL to probe for reachability.
type Domain struct {
	Name        string   `yaml:"name"`
	RecordTypes []string `yaml:"record_types"`
	URL         string   `yaml:"url"`
	CNAMETarget string   `yaml:"cname_target"`
	AllowedIPs  []string `yaml:"allowed_ips"`
}

// Errors reported when the configuration file is unusable. They are distinct
// from runtime check failures so the CLI can map them to exit code 1.
var (
	ErrReadConfig  = errors.New("read config")
	ErrParseConfig = errors.New("parse config")
	ErrInvalid     = errors.New("invalid config")
)

// Load reads and validates the configuration file at path, applying defaults
// for fields the file leaves unset.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrReadConfig, path, err)
	}
	return Parse(raw)
}

// Parse validates YAML configuration bytes, applying defaults.
func Parse(raw []byte) (*Config, error) {
	var cfg Config
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrParseConfig, err)
	}
	cfg.applyDefaults()
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func (c *Config) applyDefaults() {
	if c.IntervalMinutes == 0 {
		c.IntervalMinutes = DefaultIntervalMinutes
	}
	if c.StateFile == "" {
		c.StateFile = DefaultStateFile
	}
	if c.LogLevel == "" {
		c.LogLevel = DefaultLogLevel
	}
	if c.Slack.WebhookURLEnv == "" {
		c.Slack.WebhookURLEnv = "SLACK_WEBHOOK_URL"
	}
	if c.HTTP.TimeoutSeconds == 0 {
		c.HTTP.TimeoutSeconds = DefaultHTTPTimeoutSecs
	}
	if len(c.HTTP.ExpectedStatus) == 0 {
		c.HTTP.ExpectedStatus = []int{200, 204, 301, 302}
	}
	if c.HTTP.FollowRedirects == nil {
		t := true
		c.HTTP.FollowRedirects = &t
	}
	if c.HTTP.TLSCheck == nil {
		t := true
		c.HTTP.TLSCheck = &t
	}
	if c.HTTP.TLSWarnDays == 0 {
		c.HTTP.TLSWarnDays = DefaultTLSWarnDays
	}
}

// Validate reports the first configuration problem it finds. All problems are
// collected and joined so the operator can fix them in one pass.
func (c *Config) Validate() error {
	var errs []error
	add := func(format string, args ...any) {
		errs = append(errs, fmt.Errorf(format, args...))
	}

	if c.IntervalMinutes < 1 || c.IntervalMinutes > 1440 {
		add("interval_minutes: must be between 1 and 1440, got %d", c.IntervalMinutes)
	}
	if c.HTTP.TimeoutSeconds < 1 || c.HTTP.TimeoutSeconds > 120 {
		add("http.timeout_seconds: must be between 1 and 120, got %d", c.HTTP.TimeoutSeconds)
	}
	switch c.LogLevel {
	case "debug", "info", "warn", "error":
	default:
		add("log_level: must be one of debug, info, warn, error, got %q", c.LogLevel)
	}
	if c.StateFile == "" {
		add("state_file: must not be empty")
	}
	if len(c.Domains) == 0 {
		add("domains: at least one domain is required")
	}

	seen := make(map[string]struct{}, len(c.Domains))
	for i := range c.Domains {
		d := &c.Domains[i]
		prefix := fmt.Sprintf("domains[%d]", i)
		if d.Name == "" {
			add("%s.name: must not be empty", prefix)
		} else {
			key := normalizeName(d.Name)
			if _, dup := seen[key]; dup {
				add("%s.name: duplicate domain %q", prefix, d.Name)
			}
			seen[key] = struct{}{}
			prefix = fmt.Sprintf("domains[%d] (%s)", i, d.Name)
		}
		if len(d.RecordTypes) == 0 {
			add("%s.record_types: at least one record type is required", prefix)
		}
		for _, rt := range d.RecordTypes {
			if !isSupportedRecordType(rt) {
				add("%s.record_types: unsupported type %q (want A, AAAA or CNAME)", prefix, rt)
			}
		}
		if d.URL == "" {
			add("%s.url: must not be empty", prefix)
		} else if err := validateURL(d.URL); err != nil {
			add("%s.url: %v", prefix, err)
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%w: %w", ErrInvalid, errors.Join(errs...))
	}
	return nil
}

// SupportedRecordTypes lists the DNS record types Heimdall knows how to read.
var SupportedRecordTypes = []string{"A", "AAAA", "CNAME"}

func isSupportedRecordType(rt string) bool {
	for _, s := range SupportedRecordTypes {
		if s == rt {
			return true
		}
	}
	return false
}

func normalizeName(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

func validateURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("not a valid URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("scheme must be http or https, got %q", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("host must not be empty")
	}
	return nil
}

// Timeout returns the HTTP timeout as a duration.
func (c *HTTPConfig) Timeout() time.Duration {
	return time.Duration(c.TimeoutSeconds) * time.Second
}
