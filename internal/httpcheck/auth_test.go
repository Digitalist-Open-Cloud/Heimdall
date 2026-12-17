package httpcheck

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestProbeAuthBasic(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != "monitor" || pass != "s3cret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := New(Options{Timeout: 2 * time.Second, ExpectedStatus: []int{200}})

	// Without credentials the protected endpoint answers 401: unreachable.
	res := c.Check(context.Background(), srv.URL)
	if res.Reachable || res.StatusCode != 401 || res.ErrorKind != ErrStatus {
		t.Fatalf("unauthenticated Check = %+v, want 401 status error", res)
	}

	res = c.CheckProbe(context.Background(), srv.URL, Probe{Auth: &Auth{Type: "basic", Username: "monitor", Password: "s3cret"}})
	if !res.Reachable || res.StatusCode != 200 {
		t.Fatalf("authenticated CheckProbe = %+v, want reachable 200", res)
	}

	// Wrong password with credentials configured is a real status failure.
	res = c.CheckProbe(context.Background(), srv.URL, Probe{Auth: &Auth{Type: "basic", Username: "monitor", Password: "wrong"}})
	if res.Reachable || res.StatusCode != 401 || res.ErrorKind != ErrStatus {
		t.Fatalf("wrong password CheckProbe = %+v, want unreachable 401", res)
	}
}

func TestProbeAuthBearer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-1" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := New(Options{Timeout: 2 * time.Second, ExpectedStatus: []int{200}})
	res := c.CheckProbe(context.Background(), srv.URL, Probe{Auth: &Auth{Type: "bearer", Token: "tok-1"}})
	if !res.Reachable {
		t.Fatalf("CheckProbe = %+v, want reachable", res)
	}
}

func TestProbeAuthHeader(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != "k-1" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := New(Options{Timeout: 2 * time.Second, ExpectedStatus: []int{200}})
	res := c.CheckProbe(context.Background(), srv.URL, Probe{Auth: &Auth{Type: "header", Header: "X-Api-Key", Value: "k-1"}})
	if !res.Reachable {
		t.Fatalf("CheckProbe = %+v, want reachable", res)
	}
}

func TestProbeExpectedStatusOverride(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	c := New(Options{Timeout: 2 * time.Second, ExpectedStatus: []int{200}})
	// Global expects 200, the probe overrides it to accept 401 as healthy.
	res := c.CheckProbe(context.Background(), srv.URL, Probe{ExpectedStatus: []int{200, 401}})
	if !res.Reachable || res.StatusCode != 401 {
		t.Fatalf("CheckProbe = %+v, want reachable 401", res)
	}
	// An empty per-probe set falls back to the global one.
	res = c.CheckProbe(context.Background(), srv.URL, Probe{})
	if res.Reachable || res.StatusCode != 401 {
		t.Fatalf("CheckProbe with fallback = %+v, want unreachable 401", res)
	}
	t.Run("empty", func(t *testing.T) {
		res = c.CheckProbe(context.Background(), srv.URL, Probe{ExpectedStatus: nil})
		if res.Reachable {
			t.Fatalf("CheckProbe = %+v, want unreachable", res)
		}
	})
}

func TestProbeAuthOnRedirectIsNotForwardedToOtherHost(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Errorf("Authorization header leaked to cross-host redirect: %q", r.Header.Get("Authorization"))
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-1" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		http.Redirect(w, r, other.URL+"/", http.StatusFound)
	}))
	defer srv.Close()

	c := New(Options{Timeout: 2 * time.Second, ExpectedStatus: []int{200}, FollowRedirects: true})
	res := c.CheckProbe(context.Background(), srv.URL, Probe{Auth: &Auth{Type: "bearer", Token: "tok-1"}})
	if !res.Reachable {
		t.Fatalf("CheckProbe = %+v, want reachable", res)
	}
	if res.FinalURL != other.URL+"/" {
		t.Errorf("FinalURL = %q, want %q", res.FinalURL, other.URL+"/")
	}
}
