{{/* Chart name. */}}
{{- define "heimdall.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/* Release-qualified name used for every object. */}}
{{- define "heimdall.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "heimdall.selectorLabels" -}}
app.kubernetes.io/name: {{ include "heimdall.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "heimdall.labels" -}}
{{ include "heimdall.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end -}}

{{/* ServiceAccount name. */}}
{{- define "heimdall.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "heimdall.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/* PVC name: existing claim or the one this chart creates. */}}
{{- define "heimdall.pvcName" -}}
{{- if .Values.persistence.existingClaim -}}
{{- .Values.persistence.existingClaim -}}
{{- else -}}
{{- printf "%s-state" (include "heimdall.fullname" .) -}}
{{- end -}}
{{- end -}}

{{/* Name of the Secret holding the Slack webhook URL. */}}
{{- define "heimdall.slackSecretName" -}}
{{- if .Values.slack.secret.existingSecret -}}
{{- .Values.slack.secret.existingSecret -}}
{{- else -}}
{{- printf "%s-secrets" (include "heimdall.fullname" .) -}}
{{- end -}}
{{- end -}}

{{/* Effective state file path. */}}
{{- define "heimdall.stateFile" -}}
{{- if .Values.config.stateFile -}}
{{- .Values.config.stateFile -}}
{{- else -}}
{{- printf "%s/state.json" .Values.persistence.mountPath -}}
{{- end -}}
{{- end -}}

{{/* Image reference. */}}
{{- define "heimdall.image" -}}
{{- $tag := default .Chart.AppVersion .Values.image.tag -}}
{{- printf "%s:%s" .Values.image.repository $tag -}}
{{- end -}}

{{/*
Render one domain entry as YAML. Called with a domain dict from
.Values.config.domains. Field names in values are camelCase; the Heimdall
config file is snake_case, so map them explicitly.
*/}}
{{- define "heimdall.domainYAML" -}}
- name: {{ .name | quote }}
  record_types: [{{ join ", " (default (list "A") .recordTypes) }}]
{{- if .url }}
  url: {{ .url | quote }}
{{- end }}
{{- if .expectedStatus }}
  expected_status: [{{ join ", " .expectedStatus }}]
{{- end }}
{{- if .auth }}
  auth:
    type: {{ .auth.type | quote }}
{{- if .auth.username }}
    username: {{ .auth.username | quote }}
{{- end }}
{{- if .auth.passwordEnv }}
    password_env: {{ .auth.passwordEnv | quote }}
{{- end }}
{{- if .auth.tokenEnv }}
    token_env: {{ .auth.tokenEnv | quote }}
{{- end }}
{{- if .auth.header }}
    header: {{ .auth.header | quote }}
{{- end }}
{{- if .auth.valueEnv }}
    value_env: {{ .auth.valueEnv | quote }}
{{- end }}
{{- end }}
{{- end -}}
