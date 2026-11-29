package ui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

// N1: cassette redirects must apply the request query credential policy.
func TestGD245N1RecordedRedirects(t *testing.T) {
	var r recorder
	r.start(0, 0, fault.Config{})
	r.shouldCaptureResponse(1)
	r.request(proxy.Record{Seq: 1, Method: "GET", Path: "/start", At: time.Now()})
	r.response(proxy.ResponseRecord{Seq: 1, Status: http.StatusFound, Header: http.Header{
		"Location":         {"/next?access_token=opaque#receipt", "https://example.test/?%73ig=opaque&safe=1"},
		"Content-Location": {"https://[/?api_key=opaque", "/content?secret=opaque"},
	}})
	doc := r.tape(fault.Config{})
	if len(doc.Cassettes) != 1 {
		t.Fatal("redirect cassette missing")
	}
	got := doc.Cassettes[0].Response.Headers
	if got["Location"] != "/next?access_token=REDACTED#receipt, https://example.test/?%73ig=REDACTED&safe=1" ||
		got["Content-Location"] != "/content?secret=REDACTED" {
		t.Fatal("retained redirect headers did not screen their queries")
	}
}

// N5: reading or changing faults must not disclose registered rule IDs or match fields.
func TestGD245N5FaultResponsesScreenWithoutMutating(t *testing.T) {
	bus := telemetry.New()
	const seed = 731429
	p := proxy.New(nil, fault.Config{Seed: seed}, bus)
	defer p.Close()
	id := strings.Repeat("a7", 32)
	p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"t=1,v1=" + id}})
	seedText := "731" + "429"
	t.Setenv("GD245_FAULT_KEY", seedText)
	(signing.Config{SecretEnv: "GD245_FAULT_KEY"}).ObserveSecret(p.SigningSensitive())
	h := New(p, bus, Options{})
	rule := `{"id":"` + id + `","enabled":true,"match":{"path_prefix":"/` + id + `"},"fault":{"type":"latency-wave","params":{"base_ms":3}}}`
	for _, tc := range []struct {
		method, path, body string
		status             int
	}{
		{"POST", "/api/faults", rule, 201},
		{"GET", "/api/faults", "", 200},
		{"PUT", "/api/faults", `{"rules":[` + rule + `]}`, 200},
		{"PATCH", "/api/faults/" + id, `{"enabled":false}`, 200},
		{"DELETE", "/api/faults/" + id, "", 200},
	} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(tc.method, "http://127.0.0.1"+tc.path, strings.NewReader(tc.body))
		req.RemoteAddr = "127.0.0.1:1234"
		h.ServeHTTP(w, req)
		if w.Code != tc.status || strings.Contains(w.Body.String(), id) || strings.Contains(w.Body.String(), seedText) ||
			!strings.Contains(w.Body.String(), `"rules":[`) {
			t.Errorf("%s status or fault projection incorrect: %d", tc.method, w.Code)
		}
		if tc.method != "DELETE" {
			cfg := p.Config()
			if len(cfg.Rules) != 1 || cfg.Rules[0].ID != id || cfg.Rules[0].Match.PathPrefix != "/"+id || cfg.Seed != seed {
				t.Fatal("screening modified stored rules")
			}
		}
	}
}
