package tape

import "testing"

func TestGD2417InvalidUTF8AssertionName(t *testing.T) {
	doc := Tape{Version: 2, Target: "demo", Assertions: []Assertion{{Name: "bad\xffname", HTTPGet: "/api/state", ExpectStatus: 200}}}
	results, err := Run(t.Context(), doc, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].Name != "[redacted]" {
		t.Fatalf("results: %+v", results)
	}
}
