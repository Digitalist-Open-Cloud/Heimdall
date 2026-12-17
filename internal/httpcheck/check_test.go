package httpcheck

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func newChecker(expected ...int) *Checker {
	return New(Options{
		Timeout:         2 * time.Second,
		ExpectedStatus:  expected,
		FollowRedirects: true,
	})
}

func TestCheckSuccess(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.UserAgent(); got != DefaultUserAgent {
			t.Errorf("User-Agent = %q, want %q", got, DefaultUserAgent)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	res := newChecker(200).Check(context.Background(), srv.URL)
	if !res.Reachable || res.StatusCode != 200 || res.ErrorKind != ErrNone || res.Err != nil {
		t.Fatalf("Check = %+v, want reachable 200", res)
	}
	if res.FinalURL != srv.URL {
		t.Errorf("FinalURL = %q, want %q", res.FinalURL, srv.URL)
	}
	if res.Cert != nil {
		t.Errorf("Cert = %+v, want nil for plain HTTP", res.Cert)
	}
}

func TestCheckUnexpectedStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()

	res := newChecker(200, 204).Check(context.Background(), srv.URL)
	if res.Reachable {
		t.Fatalf("Check = %+v, want unreachable", res)
	}
	if res.StatusCode != 503 || res.ErrorKind != ErrStatus {
		t.Errorf("ErrorKind = %q, status = %d, want status 503", res.ErrorKind, res.StatusCode)
	}
	if res.Err == nil {
		t.Error("Err = nil, want status error")
	}
}

func TestCheckFollowsRedirects(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/final", http.StatusFound)
	}))
	defer redirect.Close()

	res := newChecker(200).Check(context.Background(), redirect.URL)
	if !res.Reachable || res.StatusCode != 200 {
		t.Fatalf("Check = %+v, want reachable after redirect", res)
	}
	if res.FinalURL != target.URL+"/final" {
		t.Errorf("FinalURL = %q, want %q", res.FinalURL, target.URL+"/final")
	}
}

func TestCheckDoesNotFollowRedirectsWhenDisabled(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusFound)
	}))
	defer redirect.Close()

	c := New(Options{Timeout: 2 * time.Second, ExpectedStatus: []int{200}, FollowRedirects: false})
	res := c.Check(context.Background(), redirect.URL)
	if res.Reachable || res.StatusCode != http.StatusFound || res.ErrorKind != ErrStatus {
		t.Fatalf("Check = %+v, want unreachable 302", res)
	}

	// A 302 is healthy when it is in the expected set.
	c = New(Options{Timeout: 2 * time.Second, ExpectedStatus: []int{200, 302}, FollowRedirects: false})
	res = c.Check(context.Background(), redirect.URL)
	if !res.Reachable || res.StatusCode != http.StatusFound {
		t.Fatalf("Check = %+v, want reachable 302", res)
	}
}

func TestCheckConnectionRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	res := newChecker(200).Check(context.Background(), "http://"+addr+"/")
	if res.Reachable {
		t.Fatalf("Check = %+v, want unreachable", res)
	}
	if res.ErrorKind != ErrConnect {
		t.Errorf("ErrorKind = %q, want %q (err: %v)", res.ErrorKind, ErrConnect, res.Err)
	}
}

func TestCheckTimeout(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		<-release
	}))
	defer func() {
		close(release)
		srv.Close()
	}()

	c := New(Options{Timeout: 100 * time.Millisecond, ExpectedStatus: []int{200}})
	start := time.Now()
	res := c.Check(context.Background(), srv.URL)
	if res.Reachable || res.ErrorKind != ErrTimeout {
		t.Fatalf("Check = %+v, want timeout", res)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("Check took %v, expected the 100ms timeout to bound it", elapsed)
	}
}

func TestCheckStageResponseTimeout(t *testing.T) {
	// The server accepts and reads the request but never answers: the hang is
	// waiting for the response, not dialling.
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		<-release
	}))
	defer func() {
		close(release)
		srv.Close()
	}()
	c := New(Options{Timeout: 100 * time.Millisecond, ExpectedStatus: []int{200}})
	res := c.Check(context.Background(), srv.URL)
	if res.ErrorKind != ErrTimeout {
		t.Fatalf("ErrorKind = %q, want timeout (err: %v)", res.ErrorKind, res.Err)
	}
	if res.Stage != StageResponse {
		t.Errorf("Stage = %q, want %q", res.Stage, StageResponse)
	}
}

func TestCheckStageDialTimeout(t *testing.T) {
	// A local dialer that blocks simulates a silently dropped SYN (firewall
	// or NetworkPolicy): the dial never completes within the timeout.
	// Use TEST-NET-1 (RFC 5737), which is not routed; on hosts where that is
	// rejected immediately the test still sees a dial-stage failure.
	c := New(Options{Timeout: 200 * time.Millisecond, ExpectedStatus: []int{200}})
	res := c.Check(context.Background(), "http://192.0.2.1:81/")
	if res.ErrorKind == ErrNone {
		t.Skip("TEST-NET-1 unexpectedly reachable on this host")
	}
	if res.Stage != StageDial {
		t.Errorf("Stage = %q, want %q (err: %v)", res.Stage, StageDial, res.Err)
	}
}

func TestCheckStageDialRefused(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()

	res := newChecker(200).Check(context.Background(), "http://"+addr+"/")
	if res.ErrorKind != ErrConnect {
		t.Fatalf("ErrorKind = %q, want connect (err: %v)", res.ErrorKind, res.Err)
	}
	if res.Stage != StageDial {
		t.Errorf("Stage = %q, want %q", res.Stage, StageDial)
	}
}

func TestCheckStageTLSOnVerificationError(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	// No trusted roots: the certificate fails verification.
	res := newChecker(200).Check(context.Background(), srv.URL)
	if res.ErrorKind != ErrTLS {
		t.Fatalf("ErrorKind = %q, want tls (err: %v)", res.ErrorKind, res.Err)
	}
	if res.Stage != StageTLS {
		t.Errorf("Stage = %q, want %q", res.Stage, StageTLS)
	}
}

func TestCheckSuccessHasNoStage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	res := newChecker(200).Check(context.Background(), srv.URL)
	if res.Stage != StageNone {
		t.Errorf("Stage = %q, want empty on success", res.Stage)
	}
}

func TestCheckBadHost(t *testing.T) {
	res := newChecker(200).Check(context.Background(), "http://invalid.invalid/")
	if res.Reachable || res.ErrorKind != ErrDNS {
		t.Fatalf("Check = %+v, want DNS error (err: %v)", res, res.Err)
	}
}

func TestCheckHTTPSRecordsCertificate(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	res := newChecker(200).Check(context.Background(), srv.URL)
	// httptest's certificate is signed by an unknown CA, so the request fails
	// verification — but the leaf certificate is still captured for reporting.
	if res.Cert == nil {
		t.Fatalf("Cert = nil, want the leaf certificate even on verification failure (err: %v)", res.Err)
	}
	if res.ErrorKind != ErrTLS {
		t.Errorf("ErrorKind = %q, want %q (err: %v)", res.ErrorKind, ErrTLS, res.Err)
	}
	if res.Reachable {
		t.Errorf("Reachable = true, want false for an unverified certificate")
	}
	if res.Cert.NotAfter.IsZero() || res.Cert.Subject == "" {
		t.Errorf("Cert = %+v, want subject and NotAfter", res.Cert)
	}
}

func TestCheckHTTPSVerifiedCertificate(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	// Trust the test server's certificate the way a real CA would be trusted.
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	c := New(Options{
		Timeout:         2 * time.Second,
		ExpectedStatus:  []int{200},
		FollowRedirects: true,
		RootCAs:         pool,
	})

	res := c.Check(context.Background(), srv.URL)
	if !res.Reachable || res.ErrorKind != ErrNone {
		t.Fatalf("Check = %+v, want reachable (err: %v)", res, res.Err)
	}
	if res.Cert == nil {
		t.Fatal("Cert = nil, want the leaf certificate")
	}
	if res.Cert.NotAfter.Before(time.Now()) {
		t.Errorf("NotAfter = %v, want a future expiry", res.Cert.NotAfter)
	}
	if res.Cert.Issuer == "" {
		t.Error("Issuer is empty")
	}
}

func TestCertificateExpiresIn(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cert := Certificate{NotAfter: now.Add(48 * time.Hour)}
	if got := cert.ExpiresIn(now); got != 48*time.Hour {
		t.Errorf("ExpiresIn = %v, want 48h", got)
	}
	if got := cert.ExpiresIn(now.Add(72 * time.Hour)); got != -24*time.Hour {
		t.Errorf("ExpiresIn after expiry = %v, want -24h", got)
	}
}

func TestClassify(t *testing.T) {
	tests := []struct {
		err  error
		want ErrorKind
	}{
		{&net.DNSError{Err: "no such host"}, ErrDNS},
		{&tls.CertificateVerificationError{}, ErrTLS},
		{&net.OpError{Op: "dial", Err: errors.New("connection refused")}, ErrConnect},
		{&net.OpError{Op: "remote error", Err: errors.New("tls: bad certificate")}, ErrTLS},
		{errors.New("x509: certificate has expired"), ErrTLS},
		{context.DeadlineExceeded, ErrTimeout},
		{errors.New("something else"), ErrOther},
	}
	for _, tt := range tests {
		if got := classify(tt.err); got != tt.want {
			t.Errorf("classify(%v) = %q, want %q", tt.err, got, tt.want)
		}
	}
}
