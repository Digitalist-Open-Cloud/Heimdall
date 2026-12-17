# Heimdall Helm chart

Installs Heimdall as a `CronJob`: it checks DNS records, HTTP(S) reachability
and TLS expiry for a list of domains and posts one Slack message per run when
something changed or a domain is unreachable.

```
deploy/helm/heimdall/
├── Chart.yaml
├── values.yaml              # every knob, documented inline
└── templates/
    ├── cronjob.yaml         # the CronJob (Forbid, backoff/active deadlines, non-root, read-only)
    ├── configmap.yaml       # config.yaml rendered from .Values.config
    ├── secret.yaml          # optional: Slack webhook + credentials (prefer existingSecret)
    ├── pvc.yaml             # state.json volume (helm keeps it on uninstall)
    ├── serviceaccount.yaml  # no token mounted; Heimdall never calls the API
    ├── networkpolicy.yaml   # egress: DNS 53, OTLP 4317, HTTP(S) to public CIDRs
    ├── prometheusrule.yaml  # stale job, unreachable, TLS, Slack failures (Prometheus Operator)
    └── namespace.yaml       # optional (createNamespace)
```

## Install

```sh
helm upgrade --install heimdall deploy/helm/heimdall \
  --namespace heimdall --create-namespace \
  --set image.repository=ghcr.io/OWNER/heimdall \
  --set image.tag=0.1.0 \
  --set slack.secret.value='https://hooks.slack.com/services/...' \
  --set 'config.domains[0].name=example.com' \
  --set 'config.domains[0].url=https://example.com/'
```

For anything beyond a quick install, keep a `values-production.yaml` (domains,
resolver, OTLP endpoint, resources) and pass `-f`; pass the webhook URL as a
Secret **not** in that file — either `--set slack.secret.value=...` or
`slack.secret.existingSecret=my-secret` (created with `kubectl` or an
ExternalSecret). The plain-text URL is also visible in Helm's release history
if passed with `--set`, which is why `existingSecret` is the recommended way.

## Key values

| Value | Default | Notes |
| --- | --- | --- |
| `schedule` | `*/5 * * * *` | Must match `config.intervalMinutes` (cooldown derives from it) |
| `image.repository` / `tag` | `digitalist/heimdall` / `""` | Empty `tag` defaults to `.Chart.AppVersion`; pin a tag or digest in production |
| `config.dns.resolver` | `1.1.1.1:53` | Point at CoreDNS (e.g. ClusterIP:53) to avoid public egress |
| `config.domains[]` | one example domain | `name`, `recordTypes`, optional `url`, `expectedStatus`, `auth` |
| `config.http.*` | 10s, [200,204,301,302], follow redirects, TLS check, 14 warn days | |
| `slack.secret.existingSecret` | `""` | Use a pre-existing Secret instead of the chart's |
| `slack.secret.value` | `""` | Value for the chart-created Secret (leave empty to patch it later) |
| `slack.secret.extra` | `{}` | Extra keys (e.g. `INTERNAL_PASSWORD`) in the chart-created Secret |
| `extraEnv` | `[]` | Usually `secretKeyRef` entries for per-domain `auth.*_env` |
| `persistence.enabled` | `true` | **State must be persistent**; disabling makes every run a baseline |
| `persistence.existingClaim` | `""` | Use an existing PVC instead of creating one |
| `persistence.accessModes` | `[ReadWriteOncePod]` | Use `ReadWriteOnce` on clusters older than 1.29 |
| `opentelemetry.endpoint` | `""` | OTLP/gRPC endpoint; empty disables export (logs stay on stdout) |
| `networkPolicy.enabled` | `true` | `clusterDNS` (kube-dns rule), `dnsCIDRs`, `publicExcept`, `otelNamespaceSelector` are configurable |
| `prometheusRule.enabled` | `false` | Requires the Prometheus Operator CRD; enable and set `labels` to match your selector |

Per-domain auth (Basic / Bearer / custom header) names env vars, not values:

```yaml
config:
  domains:
    - name: internal.example.com
      recordTypes: [A]
      url: https://internal.example.com/
      auth:
        type: basic
        username: monitor
        passwordEnv: INTERNAL_PASSWORD
slack:
  secret:
    extra:
      INTERNAL_PASSWORD: "s3cret"   # or use existingSecret / extraEnv
```

## After install

```sh
kubectl -n heimdall create job --from=cronjob/heimdall-heimdall heimdall-manual-1
kubectl -n heimdall logs -f job/heimdall-manual-1
```

The first run only records a baseline (no Slack message). A second run with
nothing changed must stay silent — that proves the PVC and state work.
`helm test` is not included; the manual job is the smoke test.

## Operational notes

- **State on a PVC.** Each run is a new pod; deleting the PVC makes the next
  run a silent re-baseline, a corrupt state file makes runs exit 2 until
  removed. The chart PVC is annotated `helm.sh/resource-policy: keep`, so
  `helm uninstall` does not delete it.
- **PVC stuck on a dead node** (e.g. `ReadWriteOncePod` still attached) blocks
  the next run. `activeDeadlineSeconds` / `startingDeadlineSeconds` bound the
  damage; a pod in `ContainerCreating` explains silent alerts.
- **`concurrencyPolicy: Forbid` is required** with a single-writer state file.
- **NetworkPolicy:** egress is allowed to cluster DNS (`kube-dns`/CoreDNS in
  `kube-system`, matched by pod label `k8s-app=kube-dns`; disable with
  `networkPolicy.clusterDNS.enabled=false`), the configured resolver CIDRs
  (`networkPolicy.dnsCIDRs`), the collector namespace (4317) and HTTP/HTTPS to
  `0.0.0.0/0` except `169.254.169.254/32` (the cloud metadata service).
  Private ranges are NOT excluded by default: some CNIs match the `except`
  list against node or masqueraded addresses, which silently drops probes to
  public sites (the probe logs `error_kind=timeout`, `stage=dial`). Add
  private ranges to `networkPolicy.publicExcept` if you do not probe internal
  hosts; a non-kube-dns CoreDNS ClusterIP needs to be in
  `networkPolicy.dnsCIDRs`.
  - Symptom `error_kind=dns, stage=dial` ("lookup … i/o timeout"): the pod's
    system resolver (CoreDNS) is unreachable — check the clusterDNS rule and
    that CoreDNS pods carry the `k8s-app: kube-dns` label in your cluster.
- **OTel:** export only when `opentelemetry.endpoint` is set. A dead collector
  never fails a run; `HeimdallJobStale` is the backstop for the job stopping.
- **Slack outage:** a failed webhook call fails the run after state is saved;
  `HeimdallSlackDeliveryFailing` fires on failed deliveries.
- **Upgrades:** the state file has a schema version; a newer binary's state
  file aborts older binaries instead of corrupting state.

## Validate locally

```sh
helm lint deploy/helm/heimdall
helm template heimdall deploy/helm/heimdall --namespace heimdall > /tmp/heimdall.yaml
kubeconform -strict -summary -ignore-missing-schemas /tmp/heimdall.yaml
```
