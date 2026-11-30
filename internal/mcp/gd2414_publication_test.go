package mcp

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

func TestGD2414TapeRunProxyStartsDuringRun(t *testing.T) {
	s := NewServer(nil, nil, Options{})
	t.Cleanup(s.stop)
	secret := "fixture-" + "late-proxy-key"
	t.Setenv("GD2414_START_KEY", secret)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		result, _ := s.call("proxy_start", []byte(`{"target":"demo"}`))
		if result["error"] != nil {
			t.Error("could not start live proxy")
		} else {
			(signing.Config{SecretEnv: "GD2414_START_KEY"}).ObserveSecret(s.p.SigningSensitive())
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"value": secret})
	}))
	defer upstream.Close()
	raw, _ := json.Marshal(map[string]string{"tape_yaml": "version: 2\ntarget: " + upstream.URL + "\nassertions: [{name: ordinary, http_get: /, json_eq: {value: want}}]\n"})
	run, _, problem := s.prepareTapeRun(raw)
	if problem != nil || run == nil {
		t.Fatal("could not prepare tape")
	}
	result := run(t.Context())
	data, err := json.Marshal(result)
	if err != nil || result["exit_code"] != 1 || bytes.Contains(data, []byte(secret)) || !bytes.Contains(data, []byte("values omitted")) {
		t.Fatal("failed assertion was not safely reported after starting live proxy")
	}
}

func TestGD2414TapeBatchScreensAtPublication(t *testing.T) {
	secret := "fixture-" + "batch-signing-key"
	t.Setenv("GD2414_BATCH_KEY", secret)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"value": secret})
	}))
	defer upstream.Close()
	wire, err := json.Marshal([]any{
		gd2414ToolCall(1, "proxy_start", map[string]any{"target": "demo"}),
		gd2414ToolCall(2, "tape_run", map[string]any{"tape_yaml": "version: 2\ntarget: " + upstream.URL + "\nassertions: [{name: " + secret + ", http_get: /, json_eq: {value: want}}]\n"}),
		gd2414ToolCall(3, "fault_set", json.RawMessage(`{"rules":[{"id":"duplicate","enabled":true,"fault":{"type":"dup-webhook","params":{"signing":{"scheme":"stripe","secret_env":"GD2414_BATCH_KEY"}}}}]}`)),
	})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := NewServer(bytes.NewReader(wire), &out, Options{}).Serve(); err != nil {
		t.Fatal(err)
	}
	var replies []struct {
		Result struct {
			Content    []struct{ Text string }
			Structured json.RawMessage `json:"structuredContent"`
			IsError    bool            `json:"isError"`
		}
	}
	if err := json.Unmarshal(out.Bytes(), &replies); err != nil || len(replies) != 3 || replies[0].Result.IsError || replies[2].Result.IsError {
		t.Fatal("proxy setup or registry update failed")
	}
	got := replies[1].Result
	if len(got.Content) != 1 || got.Content[0].Text != string(got.Structured) ||
		strings.Contains(got.Content[0].Text, secret) || !strings.Contains(got.Content[0].Text, "values omitted") {
		t.Fatal("text and structured replies did not use the same screened assertion")
	}
}

func TestGD2414TapeErrorScreensLiveRegistry(t *testing.T) {
	s := NewServer(nil, nil, Options{})
	if result, _ := s.call("proxy_start", []byte(`{"target":"demo"}`)); result["error"] != nil {
		t.Fatal("could not start live proxy")
	}
	t.Cleanup(s.stop)
	secret := "fixture-" + "private-assertion"
	t.Setenv("GD2414_ERROR_KEY", secret)
	(signing.Config{SecretEnv: "GD2414_ERROR_KEY"}).ObserveSecret(s.p.SigningSensitive())
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }))
	defer upstream.Close()
	encoded := base64.StdEncoding.EncodeToString([]byte(secret))
	raw, _ := json.Marshal(map[string]string{"tape_yaml": "version: 2\ntarget: " + upstream.URL + "\nassertions: [{name: " + encoded + ", http_get: /}]\n"})
	run, _, problem := s.prepareTapeRun(raw)
	if problem != nil || run == nil {
		t.Fatal("could not prepare tape")
	}
	result := run(t.Context())
	data, err := json.Marshal(result)
	if err != nil || result["error"] == nil || bytes.Contains(data, []byte(encoded)) {
		t.Fatal("tape error exposed live-registry material")
	}
}

func gd2414ToolCall(id int, name string, args any) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": map[string]any{"name": name, "arguments": args}}
}
