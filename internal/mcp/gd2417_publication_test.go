package mcp

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
	"github.com/hardw00t/glitchdeck/internal/ui"
)

func TestGD2417BatchRescreensValidationAndExportLabels(t *testing.T) {
	secret := "fixture-" + strings.Repeat("Q", 24)
	t.Setenv("GD2417_PUBLICATION_KEY", secret)
	for _, generic := range []bool{false, true} {
		t.Run(map[bool]string{false: "buffer", true: "generic"}[generic], func(t *testing.T) {
			batch, err := json.Marshal([]any{
				gd2414ToolCall(1, "tape_validate", map[string]any{"tape_yaml": "version: 2\ntarget: demo\nname: " + secret + "\n"}),
				gd2414ToolCall(2, "tape_export", map[string]any{"name": secret, "out_path": secret + ".yaml"}),
				gd2414ToolCall(3, "fault_set", json.RawMessage(`{"rules":[{"id":"duplicate","enabled":true,"fault":{"type":"dup-webhook","params":{"signing":{"scheme":"stripe","secret_env":"GD2417_PUBLICATION_KEY"}}}}]}`)),
			})
			if err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			var writer io.Writer = &out
			if generic {
				writer = struct{ io.Writer }{&out}
			}
			s := NewServer(bytes.NewReader(batch), writer, Options{Workdir: t.TempDir()})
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
					Content    []struct{ Text string }
					Structured json.RawMessage `json:"structuredContent"`
					IsError    bool            `json:"isError"`
				}
			}
			if err := json.Unmarshal(out.Bytes(), &replies); err != nil || len(replies) != 3 || replies[0].Result.IsError || replies[1].Result.IsError || replies[2].Result.IsError {
				t.Fatalf("batch failed: %s", out.String())
			}
			if strings.Contains(out.String(), secret) {
				t.Fatal("batch disclosed newly registered signing secret")
			}
			for _, reply := range replies[:2] {
				if len(reply.Result.Content) != 1 || reply.Result.Content[0].Text != string(reply.Result.Structured) {
					t.Fatal("inconsistent result representations")
				}
			}
		})
	}
}

func TestGD2417UnsignedBatchPreservesValidationAndExportLabels(t *testing.T) {
	batch, err := json.Marshal([]any{
		gd2414ToolCall(1, "tape_validate", map[string]any{"tape_yaml": "version: 2\ntarget: demo\nname: ordinary-name\n"}),
		gd2414ToolCall(2, "tape_export", map[string]any{"name": "ordinary-name", "out_path": "ordinary.yaml"}),
	})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	s := NewServer(bytes.NewReader(batch), struct{ io.Writer }{&out}, Options{Workdir: t.TempDir()})
	s.bus = telemetry.New()
	s.setProxy(proxy.New(nil, fault.Config{}, s.bus))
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
	if err := json.Unmarshal(out.Bytes(), &replies); err != nil || len(replies) != 2 || replies[0].Result.IsError || replies[1].Result.IsError {
		t.Fatalf("batch failed: %s", out.String())
	}
	if replies[0].Result.Structured["name"] != "ordinary-name" || replies[1].Result.Structured["name"] != "ordinary-name" || replies[1].Result.Structured["tape_path"] != "ordinary.yaml" {
		t.Fatalf("unsigned labels changed: %s", out.String())
	}
}
