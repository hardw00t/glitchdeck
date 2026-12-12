package mcp

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
	"github.com/hardw00t/glitchdeck/internal/ui"
)

func TestGD2417BatchLabelsRetainOriginRegistry(t *testing.T) {
	secret := "fixture-" + strings.Repeat("Q", 24)
	t.Setenv("GD2417_LIFETIME_KEY", secret)
	for _, signed := range []bool{false, true} {
		t.Run(map[bool]string{false: "unsigned", true: "registered"}[signed], func(t *testing.T) {
			batch := []any{
				gd2414ToolCall(1, "tape_validate", map[string]any{"tape_yaml": "version: 2\ntarget: demo\nname: " + secret + "\n"}),
				gd2414ToolCall(2, "tape_export", map[string]any{"name": secret, "out_path": secret + ".yaml"}),
			}
			if signed {
				batch = append(batch, gd2414ToolCall(3, "fault_set", json.RawMessage(`{"rules":[{"id":"duplicate","enabled":true,"fault":{"type":"dup-webhook","params":{"signing":{"scheme":"stripe","secret_env":"GD2417_LIFETIME_KEY"}}}}]}`)))
			}
			batch = append(batch, gd2414ToolCall(4, "proxy_stop", map[string]any{}))
			input, err := json.Marshal(batch)
			if err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			s := NewServer(bytes.NewReader(input), &out, Options{Workdir: t.TempDir()})
			s.bus = telemetry.New()
			s.setProxy(proxy.New(nil, fault.Config{}, s.bus))
			prepareLoopbackProxy(t, s.p)
			s.recording = ui.NewRecorder()
			s.target = "http://127.0.0.1:1234"
			if err := s.Serve(); err != nil {
				t.Fatal(err)
			}
			var replies []struct {
				Result struct {
					Structured map[string]any `json:"structuredContent"`
					IsError    bool           `json:"isError"`
				}
			}
			if err := json.Unmarshal(out.Bytes(), &replies); err != nil || len(replies) != len(batch) {
				t.Fatalf("invalid batch response: %s", out.String())
			}
			for _, r := range replies {
				if r.Result.IsError {
					t.Fatalf("batch failed: %s", out.String())
				}
			}
			if signed && strings.Contains(out.String(), secret) {
				t.Fatal("batch disclosed signing secret after proxy stop")
			}
			if !signed && (replies[0].Result.Structured["name"] != secret || replies[1].Result.Structured["name"] != secret || replies[1].Result.Structured["tape_path"] != secret+".yaml") {
				t.Fatalf("unsigned labels changed: %s", out.String())
			}
		})
	}
}
