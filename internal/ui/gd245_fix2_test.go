package ui

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

// P1: importing a tape must not expose the rule it stores.
func TestGD245Fix2P1ImportFaultProjection(t *testing.T) {
	key := strings.Repeat("fixture-", 3)
	t.Setenv("GD245_IMPORT_KEY", key)
	bus := telemetry.New()
	p := proxy.New(nil, fault.Config{}, bus)
	defer p.Close()
	(signing.Config{SecretEnv: "GD245_IMPORT_KEY"}).ObserveSecret(p.SigningSensitive())
	h := New(p, bus, Options{})
	w := httptest.NewRecorder()
	doc := "version: 2\nseed: 29\nrules: [{id: " + key + ", enabled: true, fault: {type: latency-wave}}]\n"
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/tape/import", strings.NewReader(doc))
	req.RemoteAddr = "127.0.0.1:1234"
	h.ServeHTTP(w, req)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), key) || !strings.Contains(w.Body.String(), `"seed":29`) {
		t.Fatalf("import did not return a screened fault projection (status %d)", w.Code)
	}
	cfg := p.Config()
	if len(cfg.Rules) != 1 || cfg.Rules[0].ID != key || cfg.Seed != 29 {
		t.Fatal("screening changed the imported state")
	}
}

// P2: duplicate-ID errors must be screened in both formats, including quoted IDs.
func TestGD245Fix2P2FaultErrors(t *testing.T) {
	id := strings.Repeat("fixture-", 2) + `"quoted`
	t.Setenv("GD245_FAULT_ERROR_KEY", id)
	bus := telemetry.New()
	p := proxy.New(nil, fault.Config{Rules: []fault.Rule{{ID: id, Fault: fault.Fault{Type: "latency-wave"}}}}, bus)
	defer p.Close()
	h := New(p, bus, Options{})
	rule, err := json.Marshal(p.Config().Rules[0])
	if err != nil {
		t.Fatal(err)
	}
	for _, protected := range []bool{false, true} {
		if protected {
			(signing.Config{SecretEnv: "GD245_FAULT_ERROR_KEY"}).ObserveSecret(p.SigningSensitive())
		}
		for _, accept := range []string{"application/json", "text/plain"} {
			w := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/faults", strings.NewReader(string(rule)))
			req.RemoteAddr = "127.0.0.1:1234"
			req.Header.Set("Accept", accept)
			h.ServeHTTP(w, req)
			if w.Code != http.StatusConflict || strings.Contains(w.Body.String(), "fixture-") == protected {
				t.Errorf("duplicate-ID error screening incorrect for %s, protected=%t", accept, protected)
			}
			if accept == "application/json" && !strings.Contains(w.Body.String(), `"code":"duplicate_id"`) {
				t.Error("duplicate-ID error category changed")
			}
		}
	}
}
