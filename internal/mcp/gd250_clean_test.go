package mcp

import (
	"net/http"
	"strings"
	"testing"
)

func TestGD250CleanExportHasNoRedactionMarker(t *testing.T) {
	s, proxyURL := exportTestServer(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ordinary response")) })
	req, _ := http.NewRequest("GET", proxyURL+"/", nil)
	exportTestRequest(t, req)
	for _, arg := range []string{`{"name":"capture"}`, `{"name":"capture","redact_secrets":true}`, `{"name":"capture","redact_secrets":false}`} {
		result, err := s.call("tape_export", []byte(arg))
		data, ok := result["yaml"].(string)
		if err != nil || !ok || !strings.Contains(data, "ordinary response") || strings.Contains(data, "redacted: true") || strings.Contains(data, "REDACTED") {
			t.Fatalf("%s: %v %v", arg, result, err)
		}
	}
}
