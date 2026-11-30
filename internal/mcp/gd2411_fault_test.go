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

func TestGD2411FaultSetUnknownRuleFieldsDoNotEchoKeys(t *testing.T) {
	secret := "fixture-" + strings.Repeat("X", 36)
	for _, location := range []string{"rule", "match", "fault"} {
		t.Run(location, func(t *testing.T) {
			rule := map[string]any{"id": "safe", "enabled": true, "match": map[string]any{}, "fault": map[string]any{"type": "tcp-rst"}}
			target := rule
			if location != "rule" {
				target = rule[location].(map[string]any)
			}
			target[secret] = true
			raw, _ := json.Marshal(map[string]any{"rules": []any{map[string]any{"id": "first", "enabled": true, "fault": map[string]any{"type": "tcp-rst"}}, rule}})
			err := validArgs("fault_set", raw)
			if err == nil || err.Field != "arguments.rules[1]" || err.Reason != "unknown_field" || len(err.Allowed) != 0 {
				t.Fatalf("unexpected schema error: %#v", err)
			}
			encoded, _ := json.Marshal(err)
			if strings.Contains(string(encoded), secret) {
				t.Fatalf("response exposed key: %s", encoded)
			}
		})
	}
}

func TestGD2411FaultSetUpsertReportsSubmittedRuleIndex(t *testing.T) {
	s := NewServer(nil, nil, Options{})
	s.ctx = context.Background()
	if result, _ := s.call("proxy_start", []byte(`{"target":"demo"}`)); result["error"] != nil {
		t.Fatal("start failed")
	}
	defer s.stop()
	if result, _ := s.call("fault_set", []byte(`{"mode":"replace","rules":[{"id":"existing","enabled":true,"fault":{"type":"tcp-rst"}},{"id":"other","enabled":true,"fault":{"type":"tcp-rst"}}]}`)); result["error"] != nil {
		t.Fatal("initial rules failed")
	}
	for _, tc := range []struct {
		name, rules string
		index       int
	}{
		{"replace existing", `[{"id":"new","enabled":true,"fault":{"type":"tcp-rst"}},{"id":"existing","enabled":true,"match":{"proto":"bad"},"fault":{"type":"tcp-rst"}}]`, 1},
		{"append", `[{"id":"other","enabled":true,"fault":{"type":"tcp-rst"}},{"id":"new","enabled":true,"match":{"proto":"bad"},"fault":{"type":"tcp-rst"}}]`, 1},
		{"duplicate last wins", `[{"id":"existing","enabled":true,"match":{"proto":"bad"},"fault":{"type":"tcp-rst"}},{"id":"new","enabled":true,"fault":{"type":"tcp-rst"}},{"id":"existing","enabled":true,"match":{"proto":"bad"},"fault":{"type":"tcp-rst"}}]`, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			result, _ := s.call("fault_set", []byte(`{"mode":"upsert","rules":`+tc.rules+`}`))
			if result["error"] == nil || result["rule_index"] != tc.index {
				t.Fatalf("unexpected result: %#v", result)
			}
		})
	}
}

func TestGD2411FaultSetUpsertLastDuplicateCanFixEarlierRule(t *testing.T) {
	s := NewServer(nil, nil, Options{})
	s.ctx = context.Background()
	if result, _ := s.call("proxy_start", []byte(`{"target":"demo"}`)); result["error"] != nil {
		t.Fatal("start failed")
	}
	defer s.stop()
	result, _ := s.call("fault_set", []byte(`{"rules":[{"id":"same","enabled":true,"match":{"proto":"bad"},"fault":{"type":"tcp-rst"}},{"id":"same","enabled":true,"fault":{"type":"tcp-rst"}}]}`))
	if result["error"] != nil {
		t.Fatalf("last duplicate should win: %#v", result)
	}
}
