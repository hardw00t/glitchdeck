package mcp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGD249FollowupProxyTapePolicyDiagnostics(t *testing.T) {
	dir := t.TempDir()
	secret := "fixture-" + strings.Repeat("Q", 24)
	if err := os.WriteFile(filepath.Join(dir, "bad.yaml"), []byte("name: ["+secret), 0600); err != nil {
		t.Fatal("write failed")
	}
	if err := os.WriteFile(filepath.Join(dir, "large.yaml"), make([]byte, 1<<20+1), 0600); err != nil {
		t.Fatal("write failed")
	}
	s := NewServer(nil, nil, Options{Workdir: dir})
	for _, tc := range []struct{ path, want string }{
		{"bad.yaml", "invalid tape"},
		{"large.yaml", "1 MiB"},
		{"../" + secret, "escapes workdir"},
		{secret, "invalid tape"},
	} {
		raw, _ := json.Marshal(map[string]string{"target": "demo", "tape_path": tc.path})
		result, _ := s.call("proxy_start", raw)
		out, _ := json.Marshal(result)
		if result["error"] == nil || !strings.Contains(string(out), tc.want) || strings.Contains(string(out), secret) || strings.Contains(string(out), dir) {
			t.Fatal("unsafe or missing tape diagnostic")
		}
	}
}
