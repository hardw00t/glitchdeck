package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/tape"
)

const execTape = "version: 2\ntarget: demo\n"

type execReply struct {
	ID    json.RawMessage `json:"id"`
	Error *struct {
		Code int            `json:"code"`
		Data map[string]any `json:"data"`
	} `json:"error"`
	Result struct {
		IsError bool           `json:"isError"`
		Content map[string]any `json:"structuredContent"`
	} `json:"result"`
}

func execRequest(id int, args map[string]any) map[string]any {
	return map[string]any{"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": map[string]any{"name": "exec_run", "arguments": args}}
}

func execSingle(t *testing.T, opts Options, args map[string]any) execReply {
	t.Helper()
	input, err := json.Marshal(execRequest(1, args))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := NewServer(bytes.NewReader(append(input, '\n')), &out, opts).Serve(); err != nil {
		t.Fatal(err)
	}
	var reply execReply
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &reply); err != nil {
		t.Fatalf("invalid response %q: %v", out.String(), err)
	}
	return reply
}

func execErrorCode(r execReply) any {
	err, _ := r.Result.Content["error"].(map[string]any)
	return err["code"]
}

func TestExecDisabledDoesNotRun(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "created")
	for _, args := range []map[string]any{
		{"command": []string{"sh", "-c", "touch created"}, "tape_yaml": execTape},
		{"command": []string{"sh", "-c", "touch created"}, "tape_yaml": execTape, "mode": "record", "tape_out": "record.yaml"},
		{"command": []string{"sh", "-c", "touch created"}, "tape_path": "missing.yaml"},
	} {
		r := execSingle(t, Options{Workdir: dir}, args)
		if !r.Result.IsError || execErrorCode(r) != "EXEC_DISABLED" || r.Result.Content["exec"] != nil {
			t.Fatalf("response: %+v", r)
		}
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatalf("command created marker or stat failed: %v", err)
	}
}

func TestExecRecordReplayExportGate(t *testing.T) {
	if os.Getenv("GD_MCP_CASSETTE_CHILD") == "1" {
		proxyURL, err := url.Parse(os.Getenv("GLITCHDECK_PROXY_URL"))
		if err != nil {
			t.Fatal(err)
		}
		client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
		resp, err := client.Get(os.Getenv("GLITCHDECK_TARGET") + "/payment")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("status %d: %v", resp.StatusCode, err)
		}
		fmt.Print(string(body))
		return
	}
	t.Setenv("GD_MCP_CASSETTE_CHILD", "1")
	var accepts atomic.Int32
	mock := func(body string) *httptest.Server {
		s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			fmt.Fprint(w, body)
		}))
		s.Config.ConnState = func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				accepts.Add(1)
			}
		}
		s.Start()
		t.Cleanup(s.Close)
		return s
	}
	dir := t.TempDir()
	opts := Options{Workdir: dir, AllowExec: true, UpstreamAllow: []string{"127.0.0.1,unrelated.example.test"}}
	command := []string{os.Args[0], "-test.run=^TestExecRecordReplayExportGate$"}
	record := func(target, output string, redact bool) execReply {
		return execSingle(t, opts, map[string]any{
			"command": command, "mode": "record", "tape_out": output, "redact_secrets": redact,
			"tape_yaml": "version: 2\ntarget: " + target + "\nupstream_allow: [127.0.0.1]\n",
		})
	}
	up := mock("recorded response")
	if r := record(up.URL, "recorded.yaml", false); r.Result.Content["ok"] != true || accepts.Load() != 1 {
		t.Fatalf("record: %+v, accepts: %d", r, accepts.Load())
	}
	b, err := os.ReadFile(filepath.Join(dir, "recorded.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	recorded, err := tape.Decode(bytes.NewReader(b))
	if err != nil || !slices.Equal(recorded.UpstreamAllow, []string{"127.0.0.1"}) {
		t.Fatalf("recording allowlist = %v, want only the input tape entries: %v", recorded.UpstreamAllow, err)
	}
	replay := func(wantAccepts int32) {
		t.Helper()
		r := execSingle(t, opts, map[string]any{"command": command, "mode": "replay", "tape_path": "recorded.yaml"})
		if r.Result.Content["ok"] != true || !strings.Contains(fmt.Sprint(r.Result.Content["stdout"]), "recorded response") || accepts.Load() != wantAccepts {
			t.Fatalf("replay: %+v, accepts: %d", r, accepts.Load())
		}
	}
	replay(1)
	up.Close()
	accepts.Store(0)
	replay(0)

	secret := "sk-" + "ant-" + strings.Repeat("z", 24)
	up = mock(secret)
	r := record(up.URL, "blocked.yaml", false)
	b, _ = json.Marshal(r)
	if !r.Result.IsError || execErrorCode(r) != "EXPORT_BLOCKED" || strings.Contains(string(b), secret) {
		t.Fatalf("expected blocked export without a credential: %+v", r)
	}
	if _, err := os.Stat(filepath.Join(dir, "blocked.yaml")); !os.IsNotExist(err) {
		t.Fatalf("blocked output was written: %v", err)
	}
	if r = record(up.URL, filepath.Join(dir, "redacted.yaml"), true); r.Result.Content["ok"] != true {
		t.Fatalf("redacted export: %+v", r)
	}
	b, err = os.ReadFile(filepath.Join(dir, "redacted.yaml"))
	if err != nil || strings.Contains(string(b), secret) || !strings.Contains(string(b), "REDACTED") {
		t.Fatalf("output not redacted: %v", err)
	}
}

func TestExecRecordPathConfinement(t *testing.T) {
	base, outside := t.TempDir(), t.TempDir()
	dir := filepath.Join(base, "work")
	for _, sub := range []string{"a", "sub"} {
		if err := os.MkdirAll(filepath.Join(dir, sub), 0700); err != nil {
			t.Fatal(err)
		}
	}
	target := filepath.Join(outside, "original.yaml")
	if err := os.WriteFile(target, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	for link, dest := range map[string]string{"escape": outside, "a/escape": outside, "link.yaml": target, "local": "sub"} {
		if err := os.Symlink(dest, filepath.Join(dir, link)); err != nil {
			t.Skipf("symlink unavailable: %v", err)
		}
	}
	record := func(output string) execReply {
		return execSingle(t, Options{Workdir: dir, AllowExec: true}, map[string]any{
			"command": []string{os.Args[0], "-test.run=^$"}, "mode": "record",
			"tape_yaml": execTape, "tape_out": output, "allow_zero_traffic": true,
		})
	}
	for _, output := range []string{
		"../x.yaml", "a/../../x.yaml", filepath.Join(outside, "outside.yaml"),
		"escape/outside.yaml", "a/escape/x.yaml", "link.yaml", "local/out.yaml",
		"sub/../out.yaml", dir + "/sub/../out.yaml", dir + "/sub/.",
		"sub", "sub/", "sub/.", "out\x00.yaml",
	} {
		r := record(output)
		if !r.Result.IsError || execErrorCode(r) != "INVALID_PATH" {
			t.Errorf("path %q: expected INVALID_PATH, got %v", output, execErrorCode(r))
		}
	}
	for _, path := range []string{filepath.Join(base, "x.yaml"), filepath.Join(outside, "x.yaml"), filepath.Join(outside, "outside.yaml")} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("unexpected outside file %q: %v", path, err)
		}
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != "original" {
		t.Errorf("outside file changed: %q, %v", got, err)
	}
	r := record("sub/out.yaml")
	if r.Result.IsError || r.Result.Content["ok"] != true {
		t.Fatalf("nested recording failed: %+v", r)
	}
	if info, err := os.Stat(filepath.Join(dir, "sub", "out.yaml")); err != nil || !info.Mode().IsRegular() {
		t.Fatalf("nested recording not written: %v", err)
	}
}

func TestExecRecordRequiresOutput(t *testing.T) {
	r := execSingle(t, Options{Workdir: t.TempDir(), AllowExec: true}, map[string]any{
		"command": []string{"unused"}, "tape_yaml": execTape, "mode": "record",
	})
	if r.Error == nil || r.Error.Code != -32602 || r.Error.Data["field"] != "arguments.tape_out" {
		t.Fatalf("response: %+v", r)
	}
}

func TestExecCommandValidation(t *testing.T) {
	for _, tc := range []struct {
		name                    string
		command                 any
		field, reason, expected string
	}{
		{"string", "echo hi", "arguments.command", "type_mismatch", "array"},
		{"empty", []string{}, "arguments.command", "too_short", ""},
		{"empty_arg", []string{""}, "arguments.command[0]", "too_short", ""},
		{"nul", []string{"a\x00"}, "arguments.command[0]", "invalid_value", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := execSingle(t, Options{Workdir: t.TempDir(), AllowExec: true}, map[string]any{"command": tc.command, "tape_yaml": execTape})
			if r.Error == nil || r.Error.Code != -32602 || r.Error.Data["field"] != tc.field || r.Error.Data["reason"] != tc.reason {
				t.Fatalf("response: %+v", r)
			}
			if tc.expected != "" && r.Error.Data["expected"] != tc.expected {
				t.Fatalf("response: %+v", r)
			}
		})
	}
}

func TestExecCwdConfinement(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dir, "escape")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	for _, cwd := range []string{"../", outside, "escape"} {
		t.Run(cwd, func(t *testing.T) {
			r := execSingle(t, Options{Workdir: dir, AllowExec: true}, map[string]any{"command": []string{"unused"}, "tape_yaml": execTape, "cwd": cwd})
			b, _ := json.Marshal(r)
			if !r.Result.IsError || execErrorCode(r) != "INVALID_PATH" || strings.Contains(string(b), dir) || strings.Contains(string(b), outside) {
				t.Fatalf("response: %s", b)
			}
		})
	}
}

func TestExecEgressPolicy(t *testing.T) {
	for _, tc := range []struct {
		name, tape, target string
		allow              []string
	}{
		{"target", execTape, "https://example.com", nil},
		{"tape", "version: 2\ntarget: demo\nupstream_allow:\n  - evil.test\n", "", []string{"api.openai.com"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := execSingle(t, Options{Workdir: t.TempDir(), AllowExec: true, UpstreamAllow: tc.allow}, map[string]any{"command": []string{"unused"}, "tape_yaml": tc.tape, "target": tc.target})
			if !r.Result.IsError || execErrorCode(r) != "EGRESS_POLICY" {
				t.Fatalf("response: %+v", r)
			}
		})
	}
}

func TestExecDiscoveryAndBatchRejection(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		input := `{"jsonrpc":"2.0","id":1,"method":"tools/list"}` + "\n"
		var out bytes.Buffer
		if err := NewServer(strings.NewReader(input), &out, Options{Workdir: t.TempDir(), AllowExec: enabled}).Serve(); err != nil {
			t.Fatal(err)
		}
		var reply struct {
			Result struct {
				Tools []struct {
					Name string         `json:"name"`
					Meta map[string]any `json:"_meta"`
				} `json:"tools"`
			} `json:"result"`
		}
		if err := json.Unmarshal(out.Bytes(), &reply); err != nil {
			t.Fatal(err)
		}
		found := false
		for _, tool := range reply.Result.Tools {
			if tool.Name == "exec_run" {
				found = true
				if tool.Meta["execEnabled"] != enabled {
					t.Fatalf("metadata: %v", tool.Meta)
				}
			}
		}
		if !found {
			t.Fatal("exec_run missing from tools/list")
		}
	}
	batch, err := json.Marshal([]any{execRequest(2, map[string]any{"command": []string{"unused"}, "tape_yaml": execTape})})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := NewServer(bytes.NewReader(append(batch, '\n')), &out, Options{Workdir: t.TempDir(), AllowExec: true}).Serve(); err != nil {
		t.Fatal(err)
	}
	var replies []execReply
	if err := json.Unmarshal(out.Bytes(), &replies); err != nil {
		t.Fatal(err)
	}
	if len(replies) != 1 || replies[0].Error == nil || replies[0].Error.Code != -32602 || replies[0].Error.Data["reason"] != "not_batchable" {
		t.Fatalf("batch response: %s", out.String())
	}
}
