{{/* Common labels and names. */}}
{{- define "aegis.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "aegis.fullname" -}}
{{- printf "%s-%s" .Release.Name (include "aegis.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "aegis.labels" -}}
app.kubernetes.io/name: {{ include "aegis.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "aegis.secretName" -}}
{{- if .Values.secrets.existingSecret -}}
{{- .Values.secrets.existingSecret -}}
{{- else -}}
{{- include "aegis.fullname" . }}-secrets
{{- end -}}
{{- end -}}

{{- define "aegis.brainDatabaseUrl" -}}
{{- if .Values.brain.databaseUrl -}}
{{- .Values.brain.databaseUrl -}}
{{- else -}}
postgresql+asyncpg://{{ .Values.postgres.username }}:{{ .Values.postgres.password }}@aegis-postgres:5432/{{ .Values.postgres.database }}
{{- end -}}
{{- end -}}

{{- define "aegis.brainRedisUrl" -}}
{{- if .Values.brain.redisUrl -}}
{{- .Values.brain.redisUrl -}}
{{- else -}}
redis://:{{ .Values.redis.password }}@aegis-redis:6379/0
{{- end -}}
{{- end -}}
