// Package httpcheck probes configured URLs for reachability and reports on
// the TLS certificate of HTTPS endpoints.
package httpcheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// ErrorKind classifies why a probe failed. It is used as a span attribute and
// a low-cardinality metric label; the underlying error is kept in the result
// for logs.
type ErrorKind string

const (
	// ErrNone means the probe succeeded.
	ErrNone ErrorKind = ""
	// ErrTimeout means the request exceeded the configured timeout.
	ErrTimeout ErrorKind = "timeout"
	// ErrDNS means the URL's host could not be resolved.
	ErrDNS ErrorKind = "dns"
	// ErrConnect means the TCP connection could not be established.
	ErrConnect ErrorKind = "connect"
	// ErrTLS means the TLS handshake or certificate verification failed.
	ErrTLS ErrorKind = "tls"
	// ErrStatus means the server answered with an unexpected status code.
	ErrStatus ErrorKind = "status"
	// ErrOther is any failure that does not fit a more specific kind.
	ErrOther ErrorKind = "other"
)

// Certificate describes the leaf certificate of an HTTPS endpoint.
type Certificate struct {
	Subject   string
	Issuer    string
	NotBefore time.Time
	NotAfter  time.Time
}

// ExpiresIn returns the time remaining until NotAfter, which is negative once
// the certificate has expired.
func (c Certificate) ExpiresIn(now time.Time) time.Duration {
	return c.NotAfter.Sub(now)
}

// Stage is the point a probe reached before failing. On a timeout it tells
// whether the dial, the TLS handshake or waiting for the response hung —
// e.g. a silently dropped TCP SYN (firewall/NetworkPolicy) looks like a dial
// timeout, while an overloaded server looks like a response timeout.
type Stage string

const (
	// StageNone means no failure (or a failure before any stage began).
	StageNone Stage = ""
	// StageDial means the error occurred while resolving/connecting.
	StageDial Stage = "dial"
	// StageTLS means the error occurred during the TLS handshake.
	StageTLS Stage = "tls"
	// StageResponse means the request was sent and the response was awaited
	// (or the body was being read).
	StageResponse Stage = "response"
)

// Result is the outcome of one probe.
type Result struct {
	// Reachable is true when the request completed and the status code was
	// in the expected set.
	Reachable bool
	// StatusCode is the final HTTP status, or 0 when no response was read.
	StatusCode int
	// FinalURL is the URL after redirects, empty when no response was read.
	FinalURL string
	// ErrorKind classifies a failure; ErrNone on success.
	ErrorKind ErrorKind
	// Stage is how far the request got before ErrorKind occurred.
	Stage Stage
	// Err is the underlying error; nil on success.
	Err error
	// Cert is the leaf certificate when the final URL is HTTPS and a
	// handshake completed (even if the status was unexpected).
	Cert *Certificate
}

// Auth describes credentials for a single probe. Values are secrets: they are
// never logged, never put into span attributes, and never included in errors.
type Auth struct {
	// Type is "basic", "bearer" or "header".
	Type string
	// Basic
	Username string
	Password string
	// Bearer
	Token string
	// Header
	Header string
	Value  string
}

// apply sets the Authorization, or custom header, on req.
func (a *Auth) apply(req *http.Request) {
	if a == nil || a.Type == "" {
		return
	}
	switch a.Type {
	case "basic":
		req.SetBasicAuth(a.Username, a.Password)
	case "bearer":
		req.Header.Set("Authorization", "Bearer "+a.Token)
	case "header":
		req.Header.Set(a.Header, a.Value)
	}
}

// Probe is per-request settings that override the Checker defaults.
type Probe struct {
	// ExpectedStatus overrides Options.ExpectedStatus when non-empty.
	ExpectedStatus []int
	// Auth adds credentials to the request. Nil sends none.
	Auth *Auth
}

// Options configures a Checker.
type Options struct {
	// Timeout bounds a whole probe, including redirects.
	Timeout time.Duration
	// ExpectedStatus is the set of status codes considered healthy.
	ExpectedStatus []int
	// FollowRedirects controls whether 3xx responses are followed.
	FollowRedirects bool
	// UserAgent is sent with the request. Empty uses DefaultUserAgent.
	UserAgent string
	// RootCAs replaces the trusted roots used to verify TLS certificates.
	// Nil uses the system pool. Tests use it to trust httptest's certificate;
	// production code leaves it nil.
	RootCAs *x509.CertPool
}

// DefaultUserAgent identifies Heimdall to the probed server.
const DefaultUserAgent = "heimdall"

// DefaultTimeout is used when Options.Timeout is zero.
const DefaultTimeout = 10 * time.Second

// Checker probes URLs.
type Checker struct {
	opts Options
	// newTransport wraps the base transport used for probes. Nil means the
	// plain transport; the instrumentation layer installs otelhttp here.
	newTransport func(http.RoundTripper) http.RoundTripper
}

// New returns a Checker with defaults applied.
func New(opts Options) *Checker {
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeout
	}
	if opts.UserAgent == "" {
		opts.UserAgent = DefaultUserAgent
	}
	opts.ExpectedStatus = append([]int(nil), opts.ExpectedStatus...)
	return &Checker{opts: opts}
}

// Check probes rawURL with a GET request.
//
// It records the leaf certificate seen during the TLS handshake (if the final
// URL is HTTPS) and classifies failures. A 3xx response when redirects are not
// followed counts as a failure unless its status is in ExpectedStatus.
func (c *Checker) Check(ctx context.Context, rawURL string) Result {
	return c.check(ctx, rawURL, Probe{})
}

// CheckProbe is Check with per-request settings: credentials to send and an
// expected status set that overrides the Checker default.
func (c *Checker) CheckProbe(ctx context.Context, rawURL string, probe Probe) Result {
	return c.check(ctx, rawURL, probe)
}

// withTransport returns a copy of the Checker that routes requests through
// wrap applied to the base transport.
func (c *Checker) withTransport(wrap func(http.RoundTripper) http.RoundTripper) *Checker {
	clone := *c
	clone.newTransport = wrap
	return &clone
}

func (c *Checker) check(ctx context.Context, rawURL string, probe Probe) Result {
	ctx, cancel := context.WithTimeout(ctx, c.opts.Timeout)
	defer cancel()

	captured := &certCapture{}
	stage := &stageTracker{}
	base := &http.Transport{
		Proxy: nil,
		DialContext: stage.wrapDial((&net.Dialer{
			Timeout:   c.opts.Timeout,
			KeepAlive: 30 * time.Second,
		}).DialContext),
		TLSHandshakeTimeout:   c.opts.Timeout,
		ResponseHeaderTimeout: c.opts.Timeout,
		DisableKeepAlives:     true,
		TLSClientConfig: &tls.Config{
			RootCAs: c.opts.RootCAs,
			// Verification is done explicitly in verifyTLS: this lets a
			// failing or expiring certificate still be captured for the
			// TLS-expiry alert, which the default verifier hides by aborting
			// the handshake. Every error the default verifier would report is
			// returned, so security is unchanged.
			InsecureSkipVerify: true, //nolint:gosec // verified manually in verifyTLS
			// VerifyConnection runs before the TLS handshake is considered
			// complete, so touching the stage here records "tls" as the
			// current phase once a TCP connection exists.
			VerifyConnection: c.verifyTLS(captured, stage),
		},
	}
	var transport http.RoundTripper = base
	if c.newTransport != nil {
		transport = c.newTransport(base)
	}

	client := &http.Client{
		Timeout:       c.opts.Timeout,
		Transport:     transport,
		CheckRedirect: c.redirectPolicy(rawURL, probe.Auth),
	}
	defer client.CloseIdleConnections()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return Result{ErrorKind: ErrOther, Err: fmt.Errorf("build request: %w", err)}
	}
	req.Header.Set("User-Agent", c.opts.UserAgent)
	req.Header.Set("Accept", "*/*")
	probe.Auth.apply(req)

	resp, err := client.Do(req)
	if err != nil {
		return Result{ErrorKind: classify(err), Stage: stage.current(), Err: err, Cert: captured.cert}
	}
	defer func() { _ = resp.Body.Close() }()

	res := Result{
		StatusCode: resp.StatusCode,
		FinalURL:   resp.Request.URL.String(),
		Cert:       captured.cert,
	}
	if !statusExpected(resp.StatusCode, probe.ExpectedStatus, c.opts.ExpectedStatus) {
		res.ErrorKind = ErrStatus
		res.Err = fmt.Errorf("unexpected status %d", resp.StatusCode)
		return res
	}
	res.Reachable = true
	return res
}

func statusExpected(code int, perProbe, global []int) bool {
	expected := perProbe
	if len(expected) == 0 {
		expected = global
	}
	if len(expected) == 0 {
		// Without a configured set, treat the classic healthy codes as ok.
		return code == http.StatusOK || code == http.StatusNoContent ||
			code == http.StatusMovedPermanently || code == http.StatusFound
	}
	for _, want := range expected {
		if code == want {
			return true
		}
	}
	return false
}

// redirectPolicy returns the CheckRedirect function for a probe.
//
// Besides honouring FollowRedirects, it strips credentials when a redirect
// leaves the original host. The standard client would re-send Authorization
// to the same hostname on a different port and copy custom auth headers on
// any redirect; a probe must never hand its credentials to another endpoint.
func (c *Checker) redirectPolicy(rawURL string, auth *Auth) func(*http.Request, []*http.Request) error {
	if !c.opts.FollowRedirects {
		return func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	var initialHost string
	if u, err := url.Parse(rawURL); err == nil {
		initialHost = u.Host
	}
	return func(req *http.Request, _ []*http.Request) error {
		if auth == nil || req.URL.Host == initialHost {
			return nil
		}
		switch auth.Type {
		case "basic", "bearer":
			req.Header.Del("Authorization")
		case "header":
			req.Header.Del(auth.Header)
		}
		return nil
	}
}

// classify maps a client error to an ErrorKind.
func classify(err error) ErrorKind {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return ErrDNS
	}
	var tlsErr *tls.CertificateVerificationError
	if errors.As(err, &tlsErr) {
		return ErrTLS
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return ErrTimeout
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return ErrTimeout
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		if opErr.Op == "dial" {
			return ErrConnect
		}
		if opErr.Op == "remote error" || strings.Contains(err.Error(), "tls:") {
			return ErrTLS
		}
	}
	if strings.Contains(err.Error(), "tls:") || strings.Contains(err.Error(), "x509:") {
		return ErrTLS
	}
	return ErrOther
}

// stageTracker records how far a probe got. Transport callbacks run on the
// request goroutine (or at least before Do returns on error), so a plain
// field updated under a mutex is enough.
//
// The base transport always dials plain TCP; net/http wraps the connection
// in TLS afterwards for https URLs, which runs VerifyConnection and moves
// the stage to StageTLS. A plain-HTTP request never does, so the stage stays
// StageDial while connecting and becomes StageResponse on the first write.
type stageTracker struct {
	mu    sync.Mutex
	stage Stage
}

func (s *stageTracker) set(st Stage) {
	s.mu.Lock()
	s.stage = st
	s.mu.Unlock()
}

func (s *stageTracker) current() Stage {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stage
}

// wrapDial marks the dial stage before connecting and moves to the response
// stage once a connection is established (tls moves it further for https).
func (s *stageTracker) wrapDial(dial func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		s.set(StageDial)
		conn, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		s.set(StageResponse)
		return conn, nil
	}
}

// verifyTLS records the leaf certificate and then verifies the chain and
// hostname exactly as crypto/tls would with normal verification enabled.
func (c *Checker) verifyTLS(captured *certCapture, stage *stageTracker) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		stage.set(StageTLS)
		if len(cs.PeerCertificates) == 0 {
			return errors.New("tls: server presented no certificate")
		}
		leaf := cs.PeerCertificates[0]
		captured.cert = &Certificate{
			Subject:   leaf.Subject.String(),
			Issuer:    leaf.Issuer.String(),
			NotBefore: leaf.NotBefore,
			NotAfter:  leaf.NotAfter,
		}
		if leaf.NotAfter.Before(time.Now()) {
			return fmt.Errorf("tls: certificate expired at %s", leaf.NotAfter.Format(time.RFC3339))
		}
		opts := x509.VerifyOptions{
			Roots:         c.opts.RootCAs,
			DNSName:       cs.ServerName,
			Intermediates: x509.NewCertPool(),
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		for _, cert := range cs.PeerCertificates[1:] {
			opts.Intermediates.AddCert(cert)
		}
		_, err := leaf.Verify(opts)
		return err
	}
}

// certCapture remembers the leaf certificate from the last completed TLS
// handshake, including when the handshake fails verification.
type certCapture struct {
	cert *Certificate
}
