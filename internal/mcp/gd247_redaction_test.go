package mcp

import (
	"context"
	"encoding/json"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"strings"
	"testing"
)

func TestGD247_R6FaultClearScreensIDs(t *testing.T) {
	secret := "gh" + "p_" + strings.Repeat("X", 36)
	s := NewServer(nil, nil, Options{})
	s.ctx = context.Background()
	if result, _ := s.call("proxy_start", []byte(`{"target":"demo"}`)); result["error"] != nil {
		t.Fatal("start failed")
	}
	defer s.stop()
	live := "fixture-" + strings.Repeat("L", 24)
	t.Setenv("GD247_MCP_KEY", live)
	signing.Config{SecretEnv: "GD247_MCP_KEY"}.ObserveSecret(s.p.SigningSensitive())
	raw, _ := json.Marshal(map[string]any{"rules": []any{
		map[string]any{"id": secret, "enabled": true, "fault": map[string]any{"type": "tcp-rst"}},
		map[string]any{"id": live, "enabled": true, "fault": map[string]any{"type": "tcp-rst"}},
		map[string]any{"id": "safe", "enabled": true, "fault": map[string]any{"type": "tcp-rst"}},
		map[string]any{"id": "remove-me", "enabled": true, "fault": map[string]any{"type": "tcp-rst"}},
	}})
	s.call("fault_set", raw)
	result, _ := s.call("fault_clear", []byte(`{"rule_ids":["remove-me"]}`))
	out, _ := json.Marshal(result)
	if strings.Contains(string(out), secret) || strings.Contains(string(out), live) || !strings.Contains(string(out), "safe") || strings.Contains(string(out), "remove-me") {
		t.Fatal("fault summary did not safely describe the remaining rules")
	}
}

func TestGD247_R7TapeValidateScreensLabels(t *testing.T) {
	secret := "gh" + "p_" + strings.Repeat("Y", 36)
	s := NewServer(nil, nil, Options{})
	name, _ := json.Marshal(map[string]string{"tape_yaml": "version: 2\ntarget: demo\nname: " + secret + "\n"})
	result, _ := s.call("tape_validate", name)
	out, _ := json.Marshal(result)
	if strings.Contains(string(out), secret) || !strings.Contains(string(out), "[redacted]") {
		t.Fatal("validation exposed label")
	}
	incomplete, _ := json.Marshal(map[string]string{"tape_yaml": "version: 2\ntarget: demo\nincomplete: true\nincomplete_reason: " + secret + "\n"})
	result, _ = s.call("tape_validate", incomplete)
	out, _ = json.Marshal(result)
	if result["error"] != "incomplete tape" || strings.Contains(string(out), secret) || strings.Contains(string(out), "[redacted]") {
		t.Fatalf("unexpected incomplete tape diagnostic: %s", out)
	}
}
