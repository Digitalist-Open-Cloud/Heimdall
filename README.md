# Heimdall

Heimdall watches DNS records and reachability for a list of domains and alerts
to Slack when records change or a domain stops responding.

It is a single-shot Go binary intended to run as a job (for example a
Kubernetes CronJob): each run loads the configuration, performs the checks,
alerts on changes and exits.

## Status

Phase 1 (skeleton) is in place: configuration loading and validation, CLI
flags and exit codes, and the OpenTelemetry bootstrap. DNS checks,
reachability checks, state, diffing and Slack notifications are added in
later phases.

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
