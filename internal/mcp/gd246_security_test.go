package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hardw00t/glitchdeck/internal/tape"
)

// Q10: screen typed values before formatting a mismatch, without losing its path.
func TestTapeRunScreensAssertionValues(t *testing.T) {
	credential := "gh" + "p_" + strings.Repeat("X", 36)
	digest := strings.Repeat("ab", 32)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Stripe-Signature", "v1="+digest)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"actual": digest, "expected": "ordinary"})
	}))
	defer upstream.Close()
	doc := tape.Tape{Version: 2, Target: upstream.URL, Assertions: []tape.Assertion{{Name: "screen", HTTPGet: "/", JSONEq: map[string]any{
		"actual": "ordinary", "expected": map[string]any{"nested": []any{credential}},
	}}}}
	result := runTape(context.Background(), doc, "fixture", "", 3*time.Second, false)
	assertions, ok := result["assertions"].([]any)
	if !ok || len(assertions) != 1 {
		t.Fatal("missing assertion result")
	}
	failures, ok := assertions[0].(map[string]any)["failures"].([]string)
	if !ok || len(failures) != 2 || failures[0] != `actual: expected "ordinary", got [redacted]` || failures[1] != `expected: expected [redacted], got "ordinary"` {
		t.Fatal("assertion output did not preserve paths and screen both types of sensitive values")
	}
}
