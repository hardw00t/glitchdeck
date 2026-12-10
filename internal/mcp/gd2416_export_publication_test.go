package mcp

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
	"github.com/hardw00t/glitchdeck/internal/ui"
)

func TestGD2416ExportBatchWithLateSigningKey(t *testing.T) {
	secret := "fixture-" + "batch-export-private"
	t.Setenv("GD2416_EXPORT_KEY", secret)
	batch, err := json.Marshal([]any{
		gd2414ToolCall(1, "tape_export", map[string]any{"name": secret}),
		gd2414ToolCall(2, "fault_set", json.RawMessage(`{"rules":[{"id":"duplicate","enabled":true,"fault":{"type":"dup-webhook","params":{"signing":{"scheme":"stripe","secret_env":"GD2416_EXPORT_KEY"}}}}]}`)),
	})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	s := NewServer(bytes.NewReader(batch), &out, Options{})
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
	if err := json.Unmarshal(out.Bytes(), &replies); err != nil || len(replies) != 2 || replies[1].Result.IsError {
		t.Fatalf("batch: %s", out.String())
	}
	if len(replies[0].Result.Content) != 1 || replies[0].Result.Content[0].Text != string(replies[0].Result.Structured) || strings.Contains(out.String(), secret) || !replies[0].Result.IsError {
		t.Fatalf("stale export published: %s", out.String())
	}
}

func TestGD2416ExportPublicationRegistryChanges(t *testing.T) {
	for _, change := range []string{"revision", "replacement"} {
		t.Run(change, func(t *testing.T) {
			s := NewServer(nil, nil, Options{})
			s.bus = telemetry.New()
			s.setProxy(proxy.New(nil, fault.Config{}, s.bus))
			initial := s.tapeRegistry()
			secret := "fixture-" + "export-private"
			p := exportPublication{value: map[string]any{"yaml": secret}, initial: initial, current: s.tapeRegistry}
			if change == "revision" {
				t.Setenv("GD2416_REVISION_KEY", secret)
				(signing.Config{SecretEnv: "GD2416_REVISION_KEY"}).ObserveSecret(s.p.SigningSensitive())
			} else {
				s.setProxy(proxy.New(nil, fault.Config{}, s.bus))
			}
			data, err := json.Marshal(p)
			if err != nil || bytes.Contains(data, []byte(secret)) || !bytes.Contains(data, []byte("EXPORT_BLOCKED")) {
				t.Fatalf("stale export: %s (%v)", data, err)
			}
		})
	}
}

func TestGD2416UnsignedExportPreservesYAML(t *testing.T) {
	var out bytes.Buffer
	input := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"tape_export","arguments":{"name":"ordinary"}}}`
	s := NewServer(strings.NewReader(input), &out, Options{})
	s.bus = telemetry.New()
	s.setProxy(proxy.New(nil, fault.Config{}, s.bus))
	s.recording = ui.NewRecorder()
	s.target = "http://127.0.0.1:1234"
	if err := s.Serve(); err != nil {
		t.Fatal(err)
	}
	var reply struct {
		Result struct {
			Content    []struct{ Text string }
			Structured json.RawMessage `json:"structuredContent"`
			IsError    bool            `json:"isError"`
		}
	}
	if err := json.Unmarshal(out.Bytes(), &reply); err != nil {
		t.Fatal(err)
	}
	if reply.Result.IsError || len(reply.Result.Content) != 1 || reply.Result.Content[0].Text != string(reply.Result.Structured) || !strings.Contains(string(reply.Result.Structured), `"yaml"`) || !strings.Contains(string(reply.Result.Structured), "ordinary") {
		t.Fatalf("unsigned export changed: %s", out.String())
	}
}
