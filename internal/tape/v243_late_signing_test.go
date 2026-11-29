package tape

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTapeScreensRetainedAssertionDiagnosticsAfterLateObservation(t *testing.T) {
	digest := strings.Repeat("c", 32) + strings.Repeat("d", 32)
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/observe" {
			w.Header().Set("Stripe-Signature", "v1="+digest)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{
			"full": digest, "clipped": strings.Repeat("x", 192) + digest, "safe": "ordinary",
		})
	}))
	defer app.Close()
	doc := Tape{Version: 2, Target: app.URL, Assertions: []Assertion{
		{Name: "early", HTTPGet: "/early", JSONEq: map[string]any{"full": "expected", "clipped": "expected", "safe": "expected"}},
		{Name: "late", HTTPGet: "/observe", ExpectStatus: http.StatusNoContent},
	}}
	results, err := Run(t.Context(), doc, "")
	if err != nil || len(results) != 2 || len(results[0].Failures) != 3 {
		t.Fatal("missing assertion results")
	}
	for i, failure := range results[0].Failures[:2] {
		if failure != "REDACTED" {
			t.Errorf("retained diagnostic %d was not redacted", i)
		}
	}
	if !strings.Contains(results[0].Failures[2], "ordinary") {
		t.Fatal("unrelated diagnostic was not retained")
	}
}
