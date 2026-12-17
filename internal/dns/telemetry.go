package dns

// Metric and span names emitted by DNS lookups. Record values never go into
// metric labels: only domain, record_type and result, which are bounded.
const (
	// MetricChecksTotal counts lookups by domain, record_type and result
	// (ok, nxdomain, error).
	MetricChecksTotal = "dns_watch_checks_total"
	// SpanLookup wraps a single record lookup.
	SpanLookup = "dns.lookup"
)
