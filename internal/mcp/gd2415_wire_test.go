package mcp

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestGD2415WirePublicationRegistryChange(t *testing.T) {
	target, err := proxy.ParseTarget("http://127.0.0.1:12345")
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(nil, nil, Options{})
	s.bus = telemetry.New()
	s.setProxy(proxy.New(target, fault.Config{}, s.bus))
	defer s.p.Close()
	secret := strings.Repeat("b2", 32)
	s.bus.Publish("http_req", map[string]any{"path": "/old/" + secret})
	initial := s.tapeRegistry()
	value, _ := s.call("wire_events", []byte(`{}`))
	response := []any{wirePublication{value: value, initial: initial, current: s.tapeRegistry}}
	before, err := json.Marshal(response)
	if err != nil || strings.Count(string(before), secret) != 2 {
		t.Fatal("expected path in both wire representations before registration")
	}
	s.p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": []string{"t=1,v1=" + secret}})
	encoded, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), secret) {
		t.Fatal("stale wire event disclosed in batch response")
	}
}

func TestGD2415WireBatchWithLateSigningKey(t *testing.T) {
	const env = "GD2415_WIRE_SIGNING_KEY"
	secret := "fixture-" + "batch-wire-private"
	t.Setenv(env, secret)
	batch, err := json.Marshal([]any{
		gd2414ToolCall(1, "wire_events", map[string]any{}),
		gd2414ToolCall(2, "fault_set", json.RawMessage(`{"rules":[{"id":"duplicate","enabled":true,"fault":{"type":"dup-webhook","params":{"signing":{"scheme":"stripe","secret_env":"`+env+`"}}}}]}`)),
	})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	s := NewServer(bytes.NewReader(append(batch, '\n')), &out, Options{})
	s.bus = telemetry.New()
	s.setProxy(proxy.New(nil, fault.Config{}, s.bus))
	prepareLoopbackProxy(t, s.p)
	s.bus.Publish("http_req", map[string]any{"path": "/old/" + secret})
	if err := s.Serve(); err != nil {
		t.Fatal(err)
	}
	var replies []struct {
		Result struct {
			Content    []struct{ Text string }
			Structured json.RawMessage `json:"structuredContent"`
			IsError    bool
		}
	}
	if json.Unmarshal(out.Bytes(), &replies) != nil || len(replies) != 2 || replies[1].Result.IsError {
		t.Fatal("batch signing update failed")
	}
	wire := replies[0].Result
	if len(wire.Content) != 1 || wire.Content[0].Text != string(wire.Structured) ||
		!strings.Contains(wire.Content[0].Text, "EVENTS_WITHHELD") || bytes.Contains(out.Bytes(), []byte(secret)) {
		t.Fatal("stale wire result was not withheld in both representations")
	}
}

func TestGD2415FaultSummaryScreensEncodedIDs(t *testing.T) {
	secret := "sk_" + "live_" + strings.Repeat("a", 24)
	encoded := base64.StdEncoding.EncodeToString([]byte(secret))
	percentEncoded := strings.Join([]string{"g%68", "p_"}, "") + strings.Repeat("z", 36)
	cfg := fault.Config{Rules: []fault.Rule{{ID: encoded, Enabled: true}, {ID: percentEncoded, Enabled: true}, {ID: "ordinary-rule", Enabled: true}}}
	result := faultSummary(cfg, 0, nil)
	ids := result["active_rule_ids"].([]string)
	if ids[0] != "[redacted]" || ids[1] != "[redacted]" || ids[2] != "ordinary-rule" {
		t.Fatalf("unexpected IDs: %q", ids)
	}
}
