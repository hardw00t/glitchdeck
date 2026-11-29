package mcp

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestGD247_S10_ValidationDoesNotProbeEnvironment(t *testing.T) {
	guess := "fixture-" + strings.Repeat("Z", 24)
	s := NewServer(nil, nil, Options{})
	for _, suffix := range []string{"", "incomplete: true\nincomplete_reason: " + guess + "\n"} {
		doc := "version: 2\ntarget: demo\nname: " + guess + "\nscript: [{http: {path: /, signing: {scheme: stripe, secret_env: GD247_S10_KEY}}}]\n" + suffix
		raw, _ := json.Marshal(map[string]string{"tape_yaml": doc})
		t.Setenv("GD247_S10_KEY", guess)
		first, _ := s.call("tape_validate", raw)
		t.Setenv("GD247_S10_KEY", "different-value")
		second, _ := s.call("tape_validate", raw)
		encoded, _ := json.Marshal(first)
		if !reflect.DeepEqual(first, second) || strings.Contains(string(encoded), guess) {
			t.Fatal("validation disclosed a guessed value")
		}
	}
}
