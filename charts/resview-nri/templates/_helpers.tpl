{{- define "resview-nri.metricsActive" -}}
{{- $metrics := .Values.metrics | default dict -}}
{{- if or $metrics.enabled $metrics.addr -}}
true
{{- end -}}
{{- end -}}

{{- define "resview-nri.metricsPort" -}}
{{- $metrics := .Values.metrics | default dict -}}
{{- $port := int (default 9402 $metrics.port) -}}
{{- if $metrics.addr -}}
{{- $lastPart := last (splitList ":" $metrics.addr) -}}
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
{{- $metrics := .Values.metrics | default dict -}}
{{- if $metrics.addr -}}
{{- $metrics.addr -}}
{{- else -}}
{{- printf ":%s" (include "resview-nri.metricsPort" .) -}}
{{- end -}}
{{- end -}}
