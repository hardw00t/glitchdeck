package demo

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

// Q5: the demo state endpoint must screen stored identifiers without changing them.
func TestStateScreensSigningIdentifiers(t *testing.T) {
	registry := &signing.Sensitive{}
	h := NewWithSigning(func() *signing.Sensitive { return registry })
	digest := strings.Repeat("a7", 32)
	r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/checkout", strings.NewReader(fmt.Sprintf(`{"order_id":%q,"amount_cents":100,"charge":true}`, digest)))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatal("checkout failed")
	}
	state := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/state", nil))
		return w
	}
	if w := state(); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), digest) {
		t.Fatal("unsigned state changed")
	}
	registry.ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + digest}})
	if w := state(); w.Code != http.StatusOK || strings.Contains(w.Body.String(), digest) || strings.Count(w.Body.String(), "REDACTED") != 2 {
		t.Fatal("state exposed stored identifiers")
	}
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "http://127.0.0.1/checkout", strings.NewReader(fmt.Sprintf(`{"order_id":%q,"amount_cents":100,"charge":true}`, digest))))
	if w := state(); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"duplicate_charges":1`) {
		t.Fatal("screening changed stored state")
	}
	registry = &signing.Sensitive{}
	if w := state(); w.Code != http.StatusBadGateway || strings.Contains(w.Body.String(), digest) {
		t.Fatal("state exposed identifiers after registry rotation")
	}
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/reset", nil))
	if w := state(); w.Code != http.StatusOK || strings.Contains(w.Body.String(), digest) {
		t.Fatal("state unavailable after ledger reset")
	}
}

// Q5: numeric state fields are withheld when they match signing material.
func TestStateWithholdsSensitiveNumbers(t *testing.T) {
	t.Setenv("GD_Q5_SECRET", strings.Repeat("1", 3))
	registry := &signing.Sensitive{}
	(signing.Config{SecretEnv: "GD_Q5_SECRET"}).ObserveSecret(registry)
	h := NewWithSigning(func() *signing.Sensitive { return registry })
	r := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/checkout", strings.NewReader(`{"order_id":"ordinary","amount_cents":111,"charge":true}`))
	h.ServeHTTP(httptest.NewRecorder(), r)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/state", nil))
	if w.Code != http.StatusBadGateway || strings.Contains(w.Body.String(), strings.Repeat("1", 3)) {
		t.Fatal("sensitive numeric state was exposed")
	}
}

// Q5: a registry replacement during projection must withhold the snapshot.
func TestStateWithholdsOnRegistryReplacement(t *testing.T) {
	first, second := &signing.Sensitive{}, &signing.Sensitive{}
	calls := 0
	h := NewWithSigning(func() *signing.Sensitive {
		calls++
		if calls == 1 {
			return first
		}
		return second
	})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/state", nil))
	if w.Code != http.StatusBadGateway {
		t.Fatal("state survived registry replacement")
	}
}
