package tape

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
)

func TestGD2417EncodedAssertionNames(t *testing.T) {
	secret := "gh" + "p_" + strings.Repeat("X", 36)
	encoded := base64.StdEncoding.EncodeToString([]byte(secret))
	escaped := "%67" + url.PathEscape(secret[1:])
	doc := Tape{Version: 2, Target: "demo", Assertions: []Assertion{
		{Name: encoded, HTTPGet: "/api/state", ExpectStatus: 200},
		{Name: escaped, HTTPGet: "/api/state", ExpectStatus: 201},
		{Name: "ordinary check", HTTPGet: "/api/state", ExpectStatus: 200},
	}}
	results, err := Run(t.Context(), doc, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 3 || results[0].Name != "[redacted]" || len(results[0].Failures) != 0 || results[1].Name != "[redacted]" || len(results[1].Failures) == 0 || results[2].Name != "ordinary check" {
		t.Fatalf("unexpected assertion results: %+v", results)
	}
}
