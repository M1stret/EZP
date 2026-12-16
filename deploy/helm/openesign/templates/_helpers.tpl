{{/* Общие шаблоны чарта. */}}

{{- define "openesign.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "openesign.fullname" -}}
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

{{- define "openesign.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "openesign.labels" -}}
helm.sh/chart: {{ include "openesign.chart" . }}
{{ include "openesign.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: openesign
{{- end -}}

{{- define "openesign.selectorLabels" -}}
app.kubernetes.io/name: {{ include "openesign.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "openesign.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "openesign.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/* Имя Secret с ключом: явно заданное либо собранное из релиза. */}}
{{- define "openesign.keySecretName" -}}
{{- default (printf "%s-key" (include "openesign.fullname" .)) .Values.keyFile.secretName -}}
{{- end -}}
