{{- define "rl.labels" -}}
app.kubernetes.io/part-of: rl-openshell
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end -}}

{{/* Image reference: rl.image (list $ "rl-inspect" "inspect") */}}
{{- define "rl.image" -}}
{{- $ := index . 0 -}}{{- $name := index . 1 -}}{{- $key := index . 2 -}}
{{- $digest := index $.Values.image.digests $key -}}
{{ $.Values.image.registry }}/{{ $name }}{{ if $digest }}@{{ $digest }}{{ else }}:{{ $.Values.image.tag }}{{ end }}
{{- end -}}

{{/* Scheduling for rl-inspect and rl-interceptor pods. */}}
{{- define "rl.scheduling" -}}
{{- with .Values.nodeSelector }}
nodeSelector: {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.tolerations }}
tolerations: {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.affinity }}
affinity: {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}

{{/* SSL_CERT_FILE env entry when the gateway CA is trusted. */}}
{{- define "rl.caEnv" -}}
{{- if .Values.gateway.trustCA }}
- {name: SSL_CERT_FILE, value: /etc/rl/gateway-ca/ca.crt}
{{- end }}
{{- end -}}
