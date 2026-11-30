package demo

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

func TestGD2415LedgerScreensEncodedCredentials(t *testing.T) {
	secret := "private-signing-value-2947"
	t.Setenv("GD2415_LEDGER_SECRET", secret)
	registry := &signing.Sensitive{}
	(signing.Config{SecretEnv: "GD2415_LEDGER_SECRET"}).ObserveSecret(registry)
	h := NewWithSigning(func() *signing.Sensitive { return registry })
	encoded := base64.StdEncoding.EncodeToString([]byte(secret))
	providerToken := "gh" + "p_" + strings.Repeat("X", 36)
	percent := "%" + hex.EncodeToString([]byte(providerToken[:1])) + providerToken[1:]
	ordinary := "ordinary-order-123"
	for _, id := range []string{encoded, percent, ordinary} {
		for _, path := range []string{"/checkout", "/webhooks/payment"} {
			body := fmt.Sprintf(`{"order_id":%q,"amount_cents":100,"charge":true}`, id)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "http://127.0.0.1"+path, strings.NewReader(body)))
			if w.Code != http.StatusOK {
				t.Fatalf("%s returned %d", path, w.Code)
			}
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/state", nil))
	var state struct {
		Orders  []entry `json:"orders"`
		Charges []entry `json:"charges"`
	}
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &state) != nil {
		t.Fatalf("state request failed: %d", w.Code)
	}
	if strings.Contains(w.Body.String(), encoded) || strings.Contains(w.Body.String(), percent) || strings.Contains(w.Body.String(), secret) {
		t.Fatal("state exposed encoded credential")
	}
	if len(state.Orders) != 3 || len(state.Charges) != 6 {
		t.Fatalf("unexpected ledger sizes: %d orders, %d charges", len(state.Orders), len(state.Charges))
	}
	if state.Orders[0].OrderID != "REDACTED" || state.Orders[1].OrderID != "REDACTED" ||
		state.Charges[0].OrderID != "REDACTED" || state.Charges[1].OrderID != "REDACTED" ||
		state.Charges[2].OrderID != "REDACTED" || state.Charges[3].OrderID != "REDACTED" {
		t.Fatal("credential-bearing order or charges not redacted")
	}
	if state.Orders[2].OrderID != ordinary || state.Charges[4].OrderID != ordinary || state.Charges[5].OrderID != ordinary {
		t.Fatal("ordinary order or charges changed")
	}
}
