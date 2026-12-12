package ui

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/tape"
)

func TestPartialIdentityCassetteOmitsBodyOnlyWithProtection(t *testing.T) {
	digest := strings.Repeat("a", 32) + strings.Repeat("b", 32)
	prefix := digest[:63]
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Range", "bytes 0-62/64")
		w.Header().Set("Content-Encoding", "identity")
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusPartialContent)
		_, _ = io.WriteString(w, prefix)
	}))
	defer app.Close()
	target, _ := proxy.ParseTarget(app.URL)
	for _, retry := range []bool{false, true} {
		cfg := fault.Config{}
		if retry {
			cfg.Rules = []fault.Rule{{ID: "dup", Enabled: true, Fault: fault.Fault{Type: "dup-webhook", Params: map[string]any{"mode": "timeout_retry", "delay_ms": 0}}}}
		}
		for _, protected := range []bool{false, true} {
			p := proxy.New(target, cfg, nil)
			recording := NewRecorder()
			recording.Start(p)
			signature, want := "", prefix
			if protected {
				signature, want = "v1="+digest, "REDACTED"
			}
			sendSigningReviewRequest(p, "/", signature)
			if p.Wait(t.Context()) != nil {
				t.Fatal("unexpected capture failure")
			}
			recording.Stop()
			doc, err := recording.Export("range")
			if err == nil {
				doc, err = tape.PrepareExport(doc, false)
			}
			if err != nil || len(doc.Cassettes) != 1 || doc.Cassettes[0].Response.Body != want || doc.Cassettes[0].Response.Truncated != protected {
				t.Errorf("wrong cassette body for identity range (protected=%t, timeout retry=%t)", protected, retry)
			}
			p.Close()
		}
	}
}
