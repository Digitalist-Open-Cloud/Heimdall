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
capture and expiry reporting.

Phase 4 (state and diffing) is in place: each run loads `state_file`,
compares the new observations with the last known state, emits change and
transition events, and saves the new state atomically.

Phase 5 (Slack) is in place: all events of a run are grouped into one Block
Kit message posted to an incoming webhook, with the trace id in the footer.
`-dry-run` prints the payload instead of sending it.

## Slack

Set `slack.webhook_url_env` (default `SLACK_WEBHOOK_URL`) to the name of the
environment variable holding an incoming-webhook URL. In Kubernetes that is a
`Secret` wired with `secretKeyRef`; the URL is never written to the config.

- One message per run: every domain's events are grouped into sections in a
  single Block Kit payload.
- Each event renders as a line: ⚠️ DNS records changed (`+added` / `-removed`
  per record type), 🔴 unreachable (HTTP status, error kind, error text), ✅
  recovered, 🟡 TLS expiring, 🔴 TLS expired.
- The footer carries the timestamp and, when a span is active, the trace id so
  an alert can be matched to its trace.
- A missing webhook URL is a startup error (exit 2), not a silently dropped
  alert. A failed webhook call fails the run after state is saved, so the
  change is not re-alerted forever by a Slack outage.
- `-dry-run` prints the exact JSON payload to stdout and sends nothing; the
  webhook URL is not required in dry-run mode.

## How a run decides to alert

State is one JSON file per installation (`state_file`, **on a Kubernetes
PersistentVolumeClaim** — a fresh pod has no local disk, so state must survive
between runs).

- **First run (no state file):** baseline only. Records, reachability and
  certificate are recorded; nothing is alerted, even if a domain is already
  unreachable.
- **DNS change:** records are compared per type as sets. Anything added,
  removed or replaced triggers one `dns_change` event for the domain. The
  first time a record type is observed it is just recorded.
- **Lookup failure vs NXDOMAIN:** a failed lookup (timeout, SERVFAIL) leaves
  the previous records in state and never looks like a change. NXDOMAIN is a
  real answer: the record set becomes empty and triggers a change if records
  existed before.
- **Reachability:** only domains with a `url` are probed. Alerts fire only on a
  transition — reachable → unreachable (`unreachable`, with status code and
  error kind) and unreachable → reachable (`recovered`). Repeated failing runs
  do not re-alert. A failed probe logs `stage` next to `error_kind`: `dial`
  means the TCP connection never completed (firewall/NetworkPolicy drops the
  SYN), `tls` the handshake failed, `response` the server accepted but did not
  answer in time.
- **TLS:** a certificate enters the warning window (`tls_expiring`, within
  `http.tls_warn_days`) or has expired (`tls_expired`); `http.tls_check: false`
  disables both.
- **Cooldown:** an event kind that was already sent for a domain is suppressed
  for `interval_minutes` worth of time; `recovered` is never suppressed.
- **Every save is atomic** (temp file + rename in the same directory), so a
  pod killed mid-write cannot truncate the file. A corrupt or newer-version
  state file aborts the run (exit 2) instead of silently re-baselining; delete
  it to re-baseline.
- **One domain's failed check** does not fail the run. If *every* DNS lookup
  fails, the run is marked failed so a dead resolver shows up.

## Usage

```
heimdall -config /etc/heimdall/config.yaml [-dry-run] [-version]
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `-config` | `$HEIMDALL_CONFIG` or `/etc/heimdall/config.yaml` | Configuration file |
| `-dry-run` | `false` | Check and report without sending alerts or writing state |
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

`url` is optional per domain. Without it the domain is watched for DNS changes
only: no reachability probe is sent, no TLS certificate is checked, and the
stored reachability fields are left as they were.

### Protected endpoints

A domain whose URL needs credentials gets an `auth` block. Only the **names**
of environment variables are in the config; the values come from the
environment (in Kubernetes, `secretKeyRef` in the CronJob's env):

```yaml
auth:
  type: basic          # username + password_env
  username: monitor
  password_env: INTERNAL_PASSWORD
# or
auth:
  type: bearer         # token_env -> Authorization: Bearer <token>
  token_env: API_TOKEN
# or
auth:
  type: header         # custom header from an env var
  header: X-Api-Key
  value_env: PARTNER_API_KEY
```

- A missing/empty secret env var is a check error, not an outage: the probe is
  not sent unauthenticated (which would report a false 401), the previous
  state is kept and the run logs the misconfiguration.
- Credentials are sent only to the configured host: they are stripped when a
  redirect leaves it. They never appear in logs, spans, metrics or errors.
- A 401/403 with credentials configured is a real `unreachable` status
  failure (wrong password, revoked token, protected endpoint broken).
- A URL whose design answers 401/403 (a login-gated page) can declare it
  healthy per domain with `expected_status: [200, 401]`; the global
  `http.expected_status` remains the default for every other domain.

## OpenTelemetry data

| Instrument | Type | Description |
| --- | --- | --- |
| `dns.lookup` | span | One DNS record lookup. Attributes: `dns.domain`, `dns.record_type`, `dns.resolver`, `dns.result` (`ok`, `nxdomain`, `error`), `dns.records` (normalized answers; span-only). |
| `dns_watch_checks_total` | counter | Lookups by `domain`, `record_type` and `result`. Record values never appear as metric labels. |
| `HTTP GET` | span | One probe request (created by `otelhttp`). |
| `tls.check` | span | Certificate expiry read; attributes `tls.expires_in_days`, `http.auth_configured`, and on failure `http.failure_stage` (`dial`, `tls`, `response`). |
| `dns_watch_reachable` | gauge | 1/0 per `domain`, with `result` (`reachable`/`unreachable`) and `error_kind` (`timeout`, `dns`, `connect`, `tls`, `status`, `other`). |
| `dns_watch_tls_expiry_days` | gauge | Days until certificate expiry per `domain`, when a certificate was seen. |
| `heimdall.run` | span | One run; attributes `heimdall.domains`, `heimdall.events`, `heimdall.duration_seconds`, `heimdall.failed_checks`. |
| `dns_watch_run_duration_seconds` | histogram | Duration of a run. |
| `dns_watch_last_success_timestamp` | gauge | Unix time of the last successful run; the basis for a stale-job alert. |
| `dns_watch_changes_total` | counter | DNS changes by `domain` and `record_type`. |
| `dns_watch_slack_notifications_total` | counter | Alert delivery attempts by `kind` and `result` (`sent`, `failed`, `dry_run`). |
| `slack.post` | span | The webhook HTTP request (created by `otelhttp`). |
| `slack.notify` | span | Formatting and sending one message; attribute `slack.events`. |

## Deploying on Kubernetes

A Helm chart lives in [`helm/heimdall`](helm/heimdall/README.md).
It renders:

- `CronJob` (`*/5 * * * *`, `concurrencyPolicy: Forbid`, `backoffLimit: 2`,
  `activeDeadlineSeconds: 120`) running the non-root, read-only binary
- `ConfigMap` with `config.yaml` rendered from values; optional `Secret` for
  the Slack webhook and per-domain credentials (or `existingSecret`)
- `PersistentVolumeClaim` (`ReadWriteOncePod`) mounted at `/var/lib/heimdall`
  for `state.json` — state must survive between pods
- `NetworkPolicy` restricting egress to DNS/53, HTTP(S), OTLP/4317
- `PrometheusRule` with `HeimdallJobStale`, `HeimdallDomainUnreachable`,
  `HeimdallTLSExpiringSoon`, `HeimdallTLSExpired` and
  `HeimdallSlackDeliveryFailing`

```sh
helm upgrade --install heimdall deploy/helm/heimdall \
  --namespace heimdall --create-namespace \
  --set image.repository=ghcr.io/OWNER/heimdall --set image.tag=0.1.0 \
  --set slack.secret.value='https://hooks.slack.com/services/...' \
  -f values-production.yaml
kubectl -n heimdall create job --from=cronjob/heimdall-heimdall heimdall-manual-1
```

See [`deploy/helm/heimdall/README.md`](deploy/helm/heimdall/README.md) for
values, the after-install steps and the operational gotchas (PVC, cooldown vs
schedule, NetworkPolicy, OTel).

## Continuous integration

`.github/workflows/ci.yaml` runs on pushes to `main` and on pull requests:
gofmt check, `go vet`, `go test -race` with coverage, a binary build, and
`helm lint` + `helm template` + kubeconform on the chart.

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
