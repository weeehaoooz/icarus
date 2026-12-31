{{/*
Expand the name of the chart.
*/}}
{{- define "icarus.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
*/}}
{{- define "icarus.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "icarus.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "icarus.labels" -}}
helm.sh/chart: {{ include "icarus.chart" . }}
{{ include "icarus.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{/*
Selector labels
*/}}
{{- define "icarus.selectorLabels" -}}
app.kubernetes.io/name: {{ include "icarus.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Selector labels for one component (auth-ms, admin-ms, workflow-ms, frontend).
Usage: include "icarus.componentSelector" (dict "root" $ "name" "auth-ms")
*/}}
{{- define "icarus.componentSelector" -}}
app: icarus-{{ .name }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
{{- end }}

{{/*
In-cluster host:port of a backend Service.
Usage: include "icarus.svcAddr" (dict "root" $ "name" "auth-ms" "port" 8080)
*/}}
{{- define "icarus.svcAddr" -}}
{{ include "icarus.fullname" .root }}-{{ .name }}:{{ .port }}
{{- end }}

{{/* Name of the Secret holding the service keys. */}}
{{- define "icarus.serviceKeysSecret" -}}
{{- default (printf "%s-service-keys" (include "icarus.fullname" .)) .Values.serviceAuth.existingSecret }}
{{- end }}

{{- /* Secret holding auth-ms's token signing key (Security WP7). */ -}}
{{- define "icarus.signingKeySecret" -}}
{{- default (printf "%s-signing-key" (include "icarus.fullname" .)) .Values.signingKey.existingSecret }}
{{- end }}
{{- define "icarus.signingKeySecretKey" -}}
{{- if .Values.signingKey.existingSecret }}{{ .Values.signingKey.secretKey | default "signing.pem" }}{{ else }}signing.pem{{ end }}
{{- end }}
