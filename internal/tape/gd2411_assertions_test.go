package tape

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
)

func TestGD2411UnsignedAssertionResultNames(t *testing.T) {
	token := "gh" + "p_" + strings.Repeat("X", 36)
	doc := Tape{Version: 2, Target: "demo", Assertions: []Assertion{
		{Name: "private " + token, HTTPGet: "/api/state", ExpectStatus: 200},
		{Name: "ordinary check", HTTPGet: "/api/state", ExpectStatus: 200},
	}}
	results, err := Run(t.Context(), doc, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 || results[0].Name != "[redacted]" || results[1].Name != "ordinary check" {
		t.Fatal("unsigned assertion results did not redact only the credential-bearing name")
	}
}

func TestGD2411AssertionTransportErrorScreensName(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic(http.ErrAbortHandler)
	}))
	defer upstream.Close()
	token := "gh" + "p_" + strings.Repeat("X", 36)
	doc := Tape{Version: 2, Target: upstream.URL, Assertions: []Assertion{{Name: token, HTTPGet: "/"}}}
	_, err := Run(t.Context(), doc, "")
	if err == nil || !strings.Contains(err.Error(), "assertion [redacted]: proxy transport failure") || strings.Contains(err.Error(), token) {
		t.Fatal("transport error did not safely identify the assertion")
	}
}

func TestGD2411FaultExpectationResultScreensName(t *testing.T) {
	token := "gh" + "p_" + strings.Repeat("X", 36)
	minimum := uint64(1)
	doc := Tape{
		Version: 2, Target: "demo",
		Rules:  []fault.Rule{{ID: token, Fault: fault.Fault{Type: "tcp-rst"}}},
		Expect: Expect{Faults: []FaultExpect{{Rule: token, MinApplied: &minimum}}},
	}
	results, err := Run(t.Context(), doc, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Name != "[redacted]" || len(results[0].Failures) != 1 {
		t.Fatal("fault expectation did not report the failure with a screened name")
	}
}
