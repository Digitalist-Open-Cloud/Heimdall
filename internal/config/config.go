// Package config loads and validates the Heimdall configuration file.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Default values applied when the configuration file leaves a field unset.
const (
	DefaultIntervalMinutes = 5
	DefaultHTTPTimeoutSecs = 10
	DefaultTLSWarnDays     = 14
	DefaultLogLevel        = "info"
	DefaultStateFile       = "/var/lib/heimdall/state.json"
)

// DefaultResolver is the DNS upstream used when dns.resolver is unset.
const DefaultResolver = "1.1.1.1:53"

// DefaultResolverTimeoutSecs is the DNS query timeout in seconds.
const DefaultResolverTimeoutSecs = 5

// Config is the top-level configuration for a Heimdall run.
type Config struct {
	IntervalMinutes int         `yaml:"interval_minutes"`
	StateFile       string      `yaml:"state_file"`
	LogLevel        string      `yaml:"log_level"`
	DNS             DNSConfig   `yaml:"dns"`
	Slack           SlackConfig `yaml:"slack"`
	HTTP            HTTPConfig  `yaml:"http"`
	Domains         []Domain    `yaml:"domains"`
}

// DNSConfig controls how records are resolved.
type DNSConfig struct {
	// Resolver is the upstream host:port every lookup goes through. It is
	// fixed on purpose: answers from different resolvers (CDN/geo DNS) are
	// not comparable across runs.
	Resolver       string `yaml:"resolver"`
	TimeoutSeconds int    `yaml:"timeout_seconds"`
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
	TimeoutSeconds  int    `yaml:"timeout_seconds"`
	ExpectedStatus  []int  `yaml:"expected_status"`
	FollowRedirects *bool  `yaml:"follow_redirects"`
	TLSCheck        *bool  `yaml:"tls_check"`
	TLSWarnDays     int    `yaml:"tls_warn_days"`
	UserAgent       string `yaml:"user_agent"`
}

// Domain describes what to watch for a single DNS name: its records and,
// optionally, the URL to probe for reachability. Without URL the domain is
// watched for DNS changes only: no reachability probe and no TLS check.
type Domain struct {
	Name        string   `yaml:"name"`
	RecordTypes []string `yaml:"record_types"`
	URL         string   `yaml:"url"`
	// ExpectedStatus overrides http.expected_status for this domain. It
	// exists because a login-gated endpoint may answer 401/403 by design
	// while the global list stays strict.
	ExpectedStatus []int `yaml:"expected_status"`
	// Auth configures how the probe authenticates. Nil sends no credentials.
	Auth *Auth `yaml:"auth"`
}

// Auth describes how a probe authenticates against a protected endpoint.
//
// Secret values are never stored here: the config only names the environment
// variable that holds them, which is wired from a Kubernetes Secret.
type Auth struct {
	// Type is "basic", "bearer" or "header".
	Type string `yaml:"type"`
	// Username and PasswordEnv are for type "basic". The password itself
	// is read from the named environment variable; an empty password is
	// allowed (username token style) by leaving PasswordEnv empty.
	Username    string `yaml:"username"`
	PasswordEnv string `yaml:"password_env"`
	// TokenEnv is for type "bearer": the environment variable holding the
	// bearer token.
	TokenEnv string `yaml:"token_env"`
	// Header and ValueEnv are for type "header": the header name to send and
	// the environment variable holding its value.
	Header   string `yaml:"header"`
	ValueEnv string `yaml:"value_env"`
}

// Auth types accepted by Validate.
const (
	AuthBasic  = "basic"
	AuthBearer = "bearer"
	AuthHeader = "header"
)

// SupportedAuthTypes lists the auth mechanisms the probe understands.
var SupportedAuthTypes = []string{AuthBasic, AuthBearer, AuthHeader}

// ExpectedStatusFor returns the status codes considered healthy for the
// domain, falling back to the global list.
func (d Domain) ExpectedStatusFor(global []int) []int {
	if len(d.ExpectedStatus) > 0 {
		return d.ExpectedStatus
	}
	return global
}

// ResolvedAuth is auth with the secret values read from the environment.
// It must never be logged or put into span attributes.
type ResolvedAuth struct {
	Type     string
	Username string
	Password string
	Token    string
	Header   string
	Value    string
}

// ResolveAuth reads the secret values named by a.Auth from getenv. An empty
// or nil Auth returns nil, meaning the probe sends no credentials. A secret
// environment variable that is named but unset is an error: the probe would
// otherwise silently send unauthenticated requests and report 401/403 as an
// outage.
func (d Domain) ResolveAuth(getenv func(string) string) (*ResolvedAuth, error) {
	a := d.Auth
	if a == nil {
		return nil, nil
	}
	if getenv == nil {
		getenv = os.Getenv
	}
	lookup := func(name string) (string, error) {
		v := getenv(name)
		if v == "" {
			return "", fmt.Errorf("environment variable %s is empty or unset", name)
		}
		return v, nil
	}

	switch a.Type {
	case AuthBasic:
		out := &ResolvedAuth{Type: AuthBasic, Username: a.Username}
		if a.PasswordEnv != "" {
			pw, err := lookup(a.PasswordEnv)
			if err != nil {
				return nil, err
			}
			out.Password = pw
		}
		return out, nil
	case AuthBearer:
		tok, err := lookup(a.TokenEnv)
		if err != nil {
			return nil, err
		}
		return &ResolvedAuth{Type: AuthBearer, Token: tok}, nil
	case AuthHeader:
		v, err := lookup(a.ValueEnv)
		if err != nil {
			return nil, err
		}
		return &ResolvedAuth{Type: AuthHeader, Header: a.Header, Value: v}, nil
	default:
		return nil, fmt.Errorf("unsupported auth type %q", a.Type)
	}
}

// ProbesReachability reports whether a reachability probe is configured.
func (d Domain) ProbesReachability() bool { return d.URL != "" }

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
	if c.DNS.Resolver == "" {
		c.DNS.Resolver = DefaultResolver
	}
	if c.DNS.TimeoutSeconds == 0 {
		c.DNS.TimeoutSeconds = DefaultResolverTimeoutSecs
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
	if c.DNS.TimeoutSeconds < 1 || c.DNS.TimeoutSeconds > 60 {
		add("dns.timeout_seconds: must be between 1 and 60, got %d", c.DNS.TimeoutSeconds)
	}
	if c.DNS.Resolver != "" {
		if err := validateResolver(c.DNS.Resolver); err != nil {
			add("dns.resolver: %v", err)
		}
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
		seenTypes := make(map[string]struct{}, len(d.RecordTypes))
		for _, rt := range d.RecordTypes {
			if !isSupportedRecordType(rt) {
				add("%s.record_types: unsupported type %q (want A, AAAA or CNAME)", prefix, rt)
				continue
			}
			if _, dup := seenTypes[rt]; dup {
				add("%s.record_types: duplicate type %q", prefix, rt)
			}
			seenTypes[rt] = struct{}{}
		}
		// url is optional: without it the domain is only watched for DNS
		// changes, with no reachability probe and no TLS check.
		if d.URL != "" {
			if err := validateURL(d.URL); err != nil {
				add("%s.url: %v", prefix, err)
			}
		}
		if err := validateAuth(d.Auth); err != nil {
			add("%s.auth: %v", prefix, err)
		}
		for _, code := range d.ExpectedStatus {
			if code < 100 || code > 599 {
				add("%s.expected_status: %d is not an HTTP status code", prefix, code)
			}
		}
	}
	if len(errs) > 0 {
		return fmt.Errorf("%w: %w", ErrInvalid, errors.Join(errs...))
	}
	return nil
}

func validateAuth(a *Auth) error {
	if a == nil {
		return nil
	}
	switch a.Type {
	case AuthBasic:
		if a.Username == "" && a.PasswordEnv == "" {
			return errors.New("basic auth needs a username or a password_env")
		}
		if a.TokenEnv != "" || a.Header != "" || a.ValueEnv != "" {
			return errors.New("basic auth does not use token_env, header or value_env")
		}
	case AuthBearer:
		if a.TokenEnv == "" {
			return errors.New("bearer auth needs token_env")
		}
		if a.Username != "" || a.PasswordEnv != "" || a.Header != "" || a.ValueEnv != "" {
			return errors.New("bearer auth does not use username, password_env, header or value_env")
		}
	case AuthHeader:
		if a.Header == "" {
			return errors.New("header auth needs header")
		}
		if a.ValueEnv == "" {
			return errors.New("header auth needs value_env")
		}
		if strings.ContainsAny(a.Header, " \t\r\n:") {
			return fmt.Errorf("header %q contains invalid characters", a.Header)
		}
		if a.Username != "" || a.PasswordEnv != "" || a.TokenEnv != "" {
			return errors.New("header auth does not use username, password_env or token_env")
		}
	default:
		return fmt.Errorf("unsupported type %q (want basic, bearer or header)", a.Type)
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

func validateResolver(server string) error {
	host, port, err := net.SplitHostPort(server)
	if err != nil {
		return fmt.Errorf("must be host:port, got %q: %w", server, err)
	}
	if host == "" {
		return fmt.Errorf("empty host in %q", server)
	}
	if _, err := net.LookupPort("udp", port); err != nil {
		return fmt.Errorf("bad port in %q: %w", server, err)
	}
	return nil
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

// FollowRedirectsEnabled reports whether redirects should be followed.
// Nil-safe on a zero HTTPConfig (follows redirects).
func (c *HTTPConfig) FollowRedirectsEnabled() bool {
	return c == nil || c.FollowRedirects == nil || *c.FollowRedirects
}

// TLSCheckEnabled reports whether certificate expiry should be checked.
// Nil-safe on a zero HTTPConfig (checks certificates).
func (c *HTTPConfig) TLSCheckEnabled() bool {
	return c == nil || c.TLSCheck == nil || *c.TLSCheck
}
