{{- define "resview-nri.metricsActive" -}}
{{- if or .Values.metrics.enabled .Values.metrics.addr -}}
true
{{- end -}}
{{- end -}}

{{- define "resview-nri.metricsPort" -}}
{{- $port := int (default 9402 .Values.metrics.port) -}}
{{- if .Values.metrics.addr -}}
{{- $lastPart := last (splitList ":" .Values.metrics.addr) -}}
{{- if regexMatch "^[0-9]+$" $lastPart -}}
{{- $parsed := int $lastPart -}}
{{- if gt $parsed 0 -}}
{{- $port = $parsed -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- printf "%d" $port -}}
{{- end -}}

{{- define "resview-nri.metricsAddr" -}}
{{- if .Values.metrics.addr -}}
{{- .Values.metrics.addr -}}
{{- else -}}
{{- printf ":%s" (include "resview-nri.metricsPort" .) -}}
{{- end -}}
{{- end -}}
