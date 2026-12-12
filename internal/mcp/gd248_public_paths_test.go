package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

func TestGD248_T12_IncompleteRunError(t *testing.T) {
	s := NewServer(nil, nil, Options{})
	secret := "fixture-" + strings.Repeat("I", 24)
	for _, field := range []string{"incomplete: true", "version: 3\ntruncated: true"} {
		doc := "version: 2\ntarget: demo\n" + field + "\nincomplete_reason: " + secret + "\n"
		if strings.HasPrefix(field, "version:") {
			doc = "target: demo\n" + field + "\nincomplete_reason: " + secret + "\n"
		}
		raw, _ := json.Marshal(map[string]string{"tape_yaml": doc})
		_, result, problem := s.prepareTapeRun(raw)
		out, _ := json.Marshal(result)
		if problem != nil || strings.Contains(string(out), secret) || strings.Contains(string(out), "[redacted]") || !strings.Contains(string(out), `"message":"incomplete tape"`) {
			t.Fatal("incomplete run error was not fixed")
		}
	}
}

func TestGD248_T15_InlineTapeNameScreened(t *testing.T) {
	secret := "fixture-" + strings.Repeat("K", 24)
	t.Setenv("GD248_T15_KEY", secret)
	s := NewServer(nil, nil, Options{})
	for _, name := range []string{secret, "gh" + "p_" + strings.Repeat("Z", 36), "ordinary-name"} {
		doc := "version: 2\ntarget: demo\nname: " + name + "\nscript: [{http: {path: /, signing: {scheme: stripe, secret_env: GD248_T15_KEY}}}]\n"
		raw, _ := json.Marshal(map[string]string{"tape_yaml": doc})
		run, result, problem := s.prepareTapeRun(raw)
		if problem != nil || result != nil || run == nil {
			t.Fatal("could not prepare tape")
		}
		result = run(context.Background())
		want := "[redacted]"
		if name == "ordinary-name" {
			want = name
		}
		if result["tape"] != want || result["error"] != nil {
			t.Fatal("inline tape name was not screened correctly")
		}
	}
}
