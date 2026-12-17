// Package dns resolves DNS records for Heimdall and reports them in a
// normalized, comparable form.
//
// Resolution always goes through a single explicitly configured upstream so
// that answers are reproducible across runs and hosts; the system resolver is
// never used implicitly.
package dns

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// Defaults for a Resolver.
const (
	DefaultResolver = "1.1.1.1:53"
	DefaultTimeout  = 5 * time.Second
)

// Supported record types. The configuration validator accepts exactly these.
const (
	TypeA     = "A"
	TypeAAAA  = "AAAA"
	TypeCNAME = "CNAME"
)

// SupportedTypes lists the record types in the order the config uses them.
var SupportedTypes = []string{TypeA, TypeAAAA, TypeCNAME}

// Status describes the outcome of a DNS query.
type Status string

const (
	// StatusOK means the query got a NOERROR answer.
	StatusOK Status = "ok"
	// StatusNXDomain means the name does not exist.
	StatusNXDomain Status = "nxdomain"
	// StatusError means the query failed (network error, SERVFAIL, REFUSED...).
	StatusError Status = "error"
)

// Errors returned by Resolver.Lookup alongside a StatusError result.
var (
	ErrNoResolver      = errors.New("no resolver configured")
	ErrUnsupportedType = errors.New("unsupported record type")
	ErrInvalidResolver = errors.New("invalid resolver address")
)

// Resolver answers DNS queries from a single configured upstream.
type Resolver struct {
	server  string
	timeout time.Duration
	client  *dns.Client
}

// New returns a Resolver that sends queries to server (host:port). An empty
// server uses DefaultResolver; a zero timeout uses DefaultTimeout.
func New(server string, timeout time.Duration) (*Resolver, error) {
	if server == "" {
		server = DefaultResolver
	}
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	if err := validateServer(server); err != nil {
		return nil, err
	}
	return &Resolver{
		server:  server,
		timeout: timeout,
		client:  &dns.Client{Net: "udp", Timeout: timeout},
	}, nil
}

// Server returns the upstream address queries are sent to.
func (r *Resolver) Server() string {
	if r == nil {
		return ""
	}
	return r.server
}

// Result is the outcome of a single lookup. Records is nil when the query
// failed; it is an empty, non-nil slice when the name exists but has no
// records of the requested type.
type Result struct {
	Records []string
	Status  Status
	Err     error
}

// Lookup queries the configured upstream for recordType at name.
//
// Records are normalized: IPv4 addresses in dotted-quad form, IPv6 addresses
// compressed and lowercased, CNAME targets lowercased without a trailing dot.
// Results are deduplicated and sorted so unordered upstream answers never look
// like a change.
func (r *Resolver) Lookup(ctx context.Context, name, recordType string) Result {
	if r == nil || r.server == "" {
		return Result{Status: StatusError, Err: ErrNoResolver}
	}
	if !isSupported(recordType) {
		return Result{Status: StatusError, Err: fmt.Errorf("%w: %q", ErrUnsupportedType, recordType)}
	}

	qname := dns.Fqdn(name)
	msg := new(dns.Msg)
	msg.SetQuestion(qname, typeCode(recordType))
	msg.RecursionDesired = true

	response, _, err := r.client.ExchangeContext(ctx, msg, r.server)
	if err != nil {
		return Result{Status: StatusError, Err: fmt.Errorf("query %s %s via %s: %w", name, recordType, r.server, err)}
	}
	return resultFromResponse(response, recordType)
}

func resultFromResponse(response *dns.Msg, recordType string) Result {
	if response == nil {
		return Result{Status: StatusError, Err: errors.New("empty DNS response")}
	}
	if response.Rcode != dns.RcodeSuccess {
		if response.Rcode == dns.RcodeNameError {
			return Result{Status: StatusNXDomain, Err: fmt.Errorf("NXDOMAIN for query")}
		}
		return Result{Status: StatusError, Err: fmt.Errorf("DNS rcode %s", dns.RcodeToString[response.Rcode])}
	}

	seen := make(map[string]struct{})
	records := make([]string, 0, len(response.Answer))
	for _, rr := range response.Answer {
		var value string
		switch v := rr.(type) {
		case *dns.A:
			value = normalizeIP(v.A)
		case *dns.AAAA:
			value = normalizeIP(v.AAAA)
		case *dns.CNAME:
			value = normalizeName(v.Target)
		default:
			continue
		}
		if value == "" {
			continue
		}
		if _, dup := seen[value]; dup {
			continue
		}
		seen[value] = struct{}{}
		records = append(records, value)
	}
	sortStrings(records)
	return Result{Records: records, Status: StatusOK}
}

func normalizeIP(ip net.IP) string {
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	if v6 := ip.To16(); v6 != nil {
		return strings.ToLower(v6.String())
	}
	return ""
}

func normalizeName(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}

func isSupported(recordType string) bool {
	for _, t := range SupportedTypes {
		if t == recordType {
			return true
		}
	}
	return false
}

func typeCode(recordType string) uint16 {
	switch recordType {
	case TypeA:
		return dns.TypeA
	case TypeAAAA:
		return dns.TypeAAAA
	case TypeCNAME:
		return dns.TypeCNAME
	default:
		return dns.TypeA
	}
}

func validateServer(server string) error {
	host, port, err := net.SplitHostPort(server)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", ErrInvalidResolver, server, err)
	}
	if host == "" {
		return fmt.Errorf("%w: %s: empty host", ErrInvalidResolver, server)
	}
	if _, err := net.LookupPort("udp", port); err != nil {
		return fmt.Errorf("%w: %s: bad port: %w", ErrInvalidResolver, server, err)
	}
	return nil
}

func sortStrings(s []string) {
	// insertion sort keeps zero allocations for the tiny slices DNS returns
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}
