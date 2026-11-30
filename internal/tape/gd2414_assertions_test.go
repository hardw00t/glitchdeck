package tape

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
)

func TestGD2414JSONAssertionHidesBothCredentialValues(t *testing.T) {
	secret := "fixture-" + "actual"
	want := "fixture-" + "expected"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"login":{"password":"` + secret + `"},"profile":[{"password":"` + secret + `"}],"other":{},"ordinary":"public"}`))
	}))
	defer upstream.Close()
	doc := Tape{Version: 2, Target: upstream.URL, Assertions: []Assertion{{Name: "login", HTTPGet: "/", JSONEq: map[string]any{
		"login.password": want, "profile": want, "other": map[string]any{"password": want}, "ordinary": "different",
	}}}}
	results, err := Run(t.Context(), doc, "")
	if err != nil || len(results) != 1 || len(results[0].Failures) != 4 {
		t.Fatal("expected four JSON mismatches")
	}
	text := strings.Join(results[0].Failures, "\n")
	if strings.Contains(text, secret) || strings.Contains(text, want) || !strings.Contains(text, `ordinary: expected "different", got "public"`) {
		t.Fatal("credential values leaked or ordinary mismatch values were lost")
	}
}

func TestGD2414TapeFaultAssertionScreensEncodedID(t *testing.T) {
	secret := "gh" + "p_" + strings.Repeat("X", 36)
	id := base64.RawStdEncoding.EncodeToString([]byte(secret))
	min := uint64(1)
	doc := Tape{Version: 2, Target: "demo", Rules: []fault.Rule{
		{ID: id, Fault: fault.Fault{Type: "tcp-rst"}}, {ID: "stream-reset", Fault: fault.Fault{Type: "tcp-rst"}},
	}, Expect: Expect{Faults: []FaultExpect{{Rule: id, MinApplied: &min}, {Rule: "stream-reset", MinApplied: &min}}}}
	results, err := Run(t.Context(), doc, "")
	if err != nil || len(results) != 2 || len(results[0].Failures) != 1 || len(results[1].Failures) != 1 {
		t.Fatal("expected two failed fault assertions")
	}
	if strings.Contains(results[0].Name, id) || results[1].Name != "fault stream-reset" {
		t.Fatal("fault assertion exposed a credential or hid the ordinary ID")
	}
}
