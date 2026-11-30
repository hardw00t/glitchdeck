package mcp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGD249V11ProxyStartTapeDiagnostics(t *testing.T) {
	secret := "fixture-" + strings.Repeat("Q", 24)
	for _, doc := range []string{
		"version: 2\ntarget: demo\nincomplete: true\nincomplete_reason: " + secret + "\n",
		"version: 2\ntarget: demo\nname: [" + secret + "\n",
	} {
		dir := t.TempDir()
		if os.WriteFile(filepath.Join(dir, "tape.yaml"), []byte(doc), 0600) != nil {
			t.Fatal("write failed")
		}
		s := NewServer(nil, nil, Options{Workdir: dir})
		result, _ := s.call("proxy_start", []byte(`{"target":"demo","tape_path":"tape.yaml"}`))
		out, _ := json.Marshal(result)
		if result["error"] == nil || strings.Contains(string(out), secret) {
			t.Fatal("unsafe tape diagnostic")
		}
	}
}

func TestGD249V12ProxyStartScreensTarget(t *testing.T) {
	secret := "fixture-" + strings.Repeat("K", 24)
	t.Setenv("GD249_TARGET_KEY", secret)
	dir := t.TempDir()
	doc := "version: 2\ntarget: demo\nrules: [{id: signed, enabled: true, match: {path_prefix: /}, fault: {type: dup-webhook, params: {delay_ms: 0, signing: {scheme: stripe, secret_env: GD249_TARGET_KEY}}}}]\n"
	if os.WriteFile(filepath.Join(dir, "tape.yaml"), []byte(doc), 0600) != nil {
		t.Fatal("write failed")
	}
	for _, path := range []string{secret, "gh" + "p_" + strings.Repeat("Z", 36), "ordinary"} {
		s := NewServer(nil, nil, Options{Workdir: dir})
		target := "http://127.0.0.1/" + path
		raw, _ := json.Marshal(map[string]string{"target": target, "tape_path": "tape.yaml"})
		result, _ := s.call("proxy_start", raw)
		t.Cleanup(s.stop)
		want := "http://127.0.0.1"
		if path == "ordinary" {
			want = target
		}
		if result["target_url"] != want {
			t.Fatal("target was not screened correctly")
		}
	}
}
