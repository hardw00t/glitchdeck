package demo

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

func TestGD247_R13_LedgerCredentialPatternsWithoutActiveRegistry(t *testing.T) {
	credential := strings.Join([]string{"AK", "IA", strings.Repeat("A", 16)}, "")
	for _, registry := range []*signing.Sensitive{nil, {}} {
		h := NewWithSigning(func() *signing.Sensitive { return registry })
		for _, path := range []string{"/checkout", "/webhooks/payment"} {
			body := fmt.Sprintf(`{"order_id":%q,"amount_cents":100,"charge":true}`, credential)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "http://127.0.0.1"+path, strings.NewReader(body)))
			if w.Code != http.StatusOK {
				t.Fatal("ledger request failed")
			}
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/api/state", nil))
		var state struct {
			Orders  []entry `json:"orders"`
			Charges []entry `json:"charges"`
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &state) != nil {
			t.Fatal("state request failed")
		}
		if len(state.Orders) != 1 || len(state.Charges) != 2 {
			t.Fatal("ledger entries missing")
		}
		for _, e := range append(state.Orders, state.Charges...) {
			if e.OrderID != "REDACTED" {
				t.Error("credential-bearing ledger ID was not redacted")
			}
		}
	}
}
