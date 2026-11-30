package tape

import (
	"strings"
	"testing"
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
