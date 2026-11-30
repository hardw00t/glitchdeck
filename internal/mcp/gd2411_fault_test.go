package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

func TestGD2411FaultSetValidationDoesNotEchoInput(t *testing.T) {
	s := NewServer(nil, nil, Options{})
	s.ctx = context.Background()
	if result, _ := s.call("proxy_start", []byte(`{"target":"demo"}`)); result["error"] != nil {
		t.Fatal("start failed")
	}
	defer s.stop()
	secret := "fixture-" + strings.Repeat("X", 36)
	t.Setenv("GD2411_FAULT_KEY", secret)
	(signing.Config{SecretEnv: "GD2411_FAULT_KEY"}).ObserveSecret(s.p.SigningSensitive())
	cases := []map[string]any{
		{"id": secret, "fault": map[string]any{"type": "not-a-fault"}},
		{"id": "bad", "fault": map[string]any{"type": secret}},
		{"id": "bad", "fault": map[string]any{"type": "tcp-rst", "params": map[string]any{secret: 1}}},
		{"id": "safe", "fault": map[string]any{"type": "tcp-rst"}},
	}
	for _, invalid := range cases {
		raw, _ := json.Marshal(map[string]any{"mode": "replace", "rules": []any{map[string]any{"id": "safe", "fault": map[string]any{"type": "tcp-rst"}}, invalid}})
		result, _ := s.call("fault_set", raw)
		if result["rule_index"] != 1 {
			t.Fatalf("missing zero-based rule index: %#v", result)
		}
		response := toolResult("fault_set", result)
		encoded, _ := json.Marshal(response)
		if strings.Contains(string(encoded), secret) || !strings.Contains(string(encoded), "INVALID_RULE") || !strings.Contains(string(encoded), "invalid rule") || response["isError"] != true {
			t.Fatalf("unsafe or missing validation response: %s", encoded)
		}
	}
}
