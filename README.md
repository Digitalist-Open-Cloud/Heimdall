# Heimdall

Heimdall watches DNS records and reachability for a list of domains and alerts
to Slack when records change or a domain stops responding.

It is a single-shot Go binary intended to run as a job (for example a
Kubernetes CronJob): each run loads the configuration, performs the checks,
alerts on changes and exits.

## Status

Phase 1 (skeleton) is in place: configuration loading and validation, CLI
flags and exit codes, and the OpenTelemetry bootstrap.

Phase 2 (DNS checks) is in place: A/AAAA/CNAME lookups through a single
configured upstream, with normalized and sorted answers.

Phase 3 (reachability checks) is in place: HTTP(S) GET with configurable
timeout, expected status codes and redirect handling, plus TLS certificate
capture and expiry reporting. `-dry-run` logs both the records each domain
resolves to and whether its URL is reachable.

State, diffing and Slack notifications are added in later phases.

## Usage

```
heimdall -config /etc/heimdall/config.yaml [-dry-run] [-version]
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `-config` | `$HEIMDALL_CONFIG` or `/etc/heimdall/config.yaml` | Configuration file |
| `-dry-run` | `false` | Check and report without sending alerts |
| `-version` | | Print version and exit |

Exit codes: `0` run completed, `1` configuration or usage error, `2` runtime
error.

## Configuration

See [`config.example.yaml`](config.example.yaml). Secrets such as the Slack
webhook URL are read from environment variables named in the config, never
from the file itself.

Every DNS lookup goes through the single upstream in `dns.resolver`
(default `1.1.1.1:53`) so answers from CDN or geo-aware names compare cleanly
between runs.

## OpenTelemetry data

| Instrument | Type | Description |
| --- | --- | --- |
| `dns.lookup` | span | One DNS record lookup. Attributes: `dns.domain`, `dns.record_type`, `dns.resolver`, `dns.result` (`ok`, `nxdomain`, `error`), `dns.records` (normalized answers; span-only). |
| `dns_watch_checks_total` | counter | Lookups by `domain`, `record_type` and `result`. Record values never appear as metric labels. |
| `HTTP GET` | span | One probe request (created by `otelhttp`). |
| `tls.check` | span | Certificate expiry read; attribute `tls.expires_in_days`. |
| `dns_watch_reachable` | gauge | 1/0 per `domain`, with `result` (`reachable`/`unreachable`) and `error_kind` (`timeout`, `dns`, `connect`, `tls`, `status`, `other`). |
| `dns_watch_tls_expiry_days` | gauge | Days until certificate expiry per `domain`, when a certificate was seen. |

## Continuous integration

`.github/workflows/ci.yaml` runs on pushes to `main` and on pull requests:
gofmt check, `go vet`, `go test -race` with coverage, and a binary build.

## OpenTelemetry

Traces, metrics and logs are exported over OTLP/gRPC using the standard
environment variables:

- `OTEL_EXPORTER_OTLP_ENDPOINT` — enables OTLP export (required; without it no
  exporter is started)
- `OTEL_SERVICE_NAME` — defaults to `heimdall`
- `OTEL_RESOURCE_ATTRIBUTES` — extra resource attributes
- `OTEL_SDK_DISABLED=true` — disables all OpenTelemetry providers

Logs are always written as JSON to stdout. Export failures never block or fail
a run, and every provider is flushed with a bounded timeout on exit.

## Development

```
make test
make build
```
