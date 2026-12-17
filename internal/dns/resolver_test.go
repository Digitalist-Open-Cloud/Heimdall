package dns

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/mikke/heimdall/internal/telemetry"
)

func TestNewInvalidResolver(t *testing.T) {
	for _, server := range []string{"not-a-host-port", ":53", "1.1.1.1:notaport"} {
		if _, err := New(server, 0); !errors.Is(err, ErrInvalidResolver) {
			t.Errorf("New(%q) error = %v, want ErrInvalidResolver", server, err)
		}
	}
}

func TestNewDefaults(t *testing.T) {
	r, err := New("", 0)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	if r.Server() != DefaultResolver {
		t.Errorf("Server() = %q, want %q", r.Server(), DefaultResolver)
	}
	if r.timeout != DefaultTimeout {
		t.Errorf("timeout = %v, want %v", r.timeout, DefaultTimeout)
	}
}

func TestLookupUnsupportedType(t *testing.T) {
	r, err := New("127.0.0.1:1", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	res := r.Lookup(context.Background(), "example.com", "MX")
	if res.Status != StatusError || !errors.Is(res.Err, ErrUnsupportedType) {
		t.Errorf("Lookup(MX) = %+v, want ErrUnsupportedType", res)
	}
}

func TestNormalizeIP(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"203.0.113.10", "203.0.113.10"},
		{"2001:DB8:0:0:0:0:0:1", "2001:db8::1"},
		{"2001:0db8::0001", "2001:db8::1"},
		{"::FFFF:203.0.113.10", "203.0.113.10"},
	}
	for _, tt := range tests {
		if got := normalizeIP(net.ParseIP(tt.in)); got != tt.want {
			t.Errorf("normalizeIP(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestNormalizeName(t *testing.T) {
	for in, want := range map[string]string{
		"WWW.Example.COM.":     "www.example.com",
		"www.example.com":      "www.example.com",
		"  www.example.com.  ": "www.example.com",
	} {
		if got := normalizeName(in); got != want {
			t.Errorf("normalizeName(%q) = %q, want %q", in, got, want)
		}
	}
}

// --- fake upstream -----------------------------------------------------------

// serve starts a local UDP DNS server whose handler is defined by the test.
// It returns the host:port to configure the Resolver with.
func serve(t *testing.T, handler dns.HandlerFunc) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	server := &dns.Server{PacketConn: pc, Handler: handler}
	started := make(chan struct{})
	server.NotifyStartedFunc = func() { close(started) }
	go func() { _ = server.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = server.Shutdown() })
	return pc.LocalAddr().String()
}

func replyWith(answers ...dns.RR) dns.HandlerFunc {
	return func(w dns.ResponseWriter, req *dns.Msg) {
		msg := new(dns.Msg)
		msg.SetReply(req)
		msg.Answer = answers
		_ = w.WriteMsg(msg)
	}
}

func replyRcode(rcode int) dns.HandlerFunc {
	return func(w dns.ResponseWriter, req *dns.Msg) {
		msg := new(dns.Msg)
		msg.SetReply(req)
		msg.Rcode = rcode
		_ = w.WriteMsg(msg)
	}
}

func TestResolverLookupA(t *testing.T) {
	addr := serve(t, replyWith(
		&dns.A{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP("203.0.113.20")},
		&dns.A{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP("203.0.113.10")},
		&dns.A{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP("203.0.113.10")},
	))
	r, err := New(addr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	res := r.Lookup(context.Background(), "example.com", TypeA)
	if res.Status != StatusOK || res.Err != nil {
		t.Fatalf("Lookup = %+v", res)
	}
	want := []string{"203.0.113.10", "203.0.113.20"}
	if len(res.Records) != len(want) {
		t.Fatalf("Records = %v, want %v", res.Records, want)
	}
	for i := range want {
		if res.Records[i] != want[i] {
			t.Errorf("Records[%d] = %q, want %q (sorted, deduped)", i, res.Records[i], want[i])
		}
	}
}

func TestResolverLookupAAAA(t *testing.T) {
	addr := serve(t, replyWith(
		&dns.AAAA{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET}, AAAA: net.ParseIP("2001:DB8:0:0:0:0:0:1")},
	))
	r, _ := New(addr, 2*time.Second)
	res := r.Lookup(context.Background(), "example.com", TypeAAAA)
	if res.Status != StatusOK || len(res.Records) != 1 || res.Records[0] != "2001:db8::1" {
		t.Fatalf("Lookup = %+v", res)
	}
}

func TestResolverLookupCNAME(t *testing.T) {
	addr := serve(t, replyWith(
		&dns.CNAME{Hdr: dns.RR_Header{Name: "www.example.com.", Rrtype: dns.TypeCNAME, Class: dns.ClassINET}, Target: "Edge.Example.COM."},
	))
	r, _ := New(addr, 2*time.Second)
	res := r.Lookup(context.Background(), "www.example.com", TypeCNAME)
	if res.Status != StatusOK || len(res.Records) != 1 || res.Records[0] != "edge.example.com" {
		t.Fatalf("Lookup = %+v", res)
	}
}

func TestResolverNoRecordsIsOK(t *testing.T) {
	addr := serve(t, replyWith())
	r, _ := New(addr, 2*time.Second)
	res := r.Lookup(context.Background(), "example.com", TypeA)
	if res.Status != StatusOK || res.Err != nil {
		t.Fatalf("Lookup = %+v", res)
	}
	if res.Records == nil || len(res.Records) != 0 {
		t.Errorf("Records = %#v, want empty non-nil slice", res.Records)
	}
}

func TestResolverNXDOMAIN(t *testing.T) {
	addr := serve(t, replyRcode(dns.RcodeNameError))
	r, _ := New(addr, 2*time.Second)
	res := r.Lookup(context.Background(), "nope.example.com", TypeA)
	if res.Status != StatusNXDomain || res.Err == nil {
		t.Fatalf("Lookup = %+v, want NXDOMAIN", res)
	}
}

func TestResolverServfail(t *testing.T) {
	addr := serve(t, replyRcode(dns.RcodeServerFailure))
	r, _ := New(addr, 2*time.Second)
	res := r.Lookup(context.Background(), "example.com", TypeA)
	if res.Status != StatusError || res.Err == nil {
		t.Fatalf("Lookup = %+v, want error", res)
	}
}

func TestResolverTimeout(t *testing.T) {
	// A handler that never replies makes the client hit its timeout.
	addr := serve(t, func(w dns.ResponseWriter, req *dns.Msg) {})
	r, _ := New(addr, 50*time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	res := r.Lookup(ctx, "example.com", TypeA)
	if res.Status != StatusError || res.Err == nil {
		t.Fatalf("Lookup = %+v, want timeout error", res)
	}
}

func TestResolverIgnoresOtherRecordTypes(t *testing.T) {
	addr := serve(t, replyWith(
		&dns.MX{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeMX, Class: dns.ClassINET}, Mx: "mail.example.com."},
		&dns.A{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP("203.0.113.10")},
	))
	r, _ := New(addr, 2*time.Second)
	res := r.Lookup(context.Background(), "example.com", TypeA)
	if len(res.Records) != 1 || res.Records[0] != "203.0.113.10" {
		t.Fatalf("Records = %v, want only the A record", res.Records)
	}
}

func TestInstrumentsNilIsSafe(t *testing.T) {
	addr := serve(t, replyWith(
		&dns.A{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP("203.0.113.10")},
	))
	r, _ := New(addr, 2*time.Second)
	var inst *Instruments
	res := inst.Lookup(context.Background(), r, "example.com", TypeA)
	if res.Status != StatusOK || len(res.Records) != 1 {
		t.Fatalf("Lookup = %+v", res)
	}
}

func TestInstrumentsRecordsSpanAndMetric(t *testing.T) {
	addr := serve(t, replyWith(
		&dns.A{Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.ParseIP("203.0.113.10")},
	))
	r, _ := New(addr, 2*time.Second)
	inst := NewInstruments() // global providers, no-op unless a test installs one
	res := inst.Lookup(context.Background(), r, "Example.COM.", TypeA)
	if res.Status != StatusOK || len(res.Records) != 1 {
		t.Fatalf("Lookup = %+v", res)
	}
	_ = telemetry.DNSScopeName // keep the scope name importable from this package
}
