package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGD2418ImportedAssertionScreenedForAllRenderers(t *testing.T) {
	secret := "gh" + "p_" + strings.Repeat("X", 36)
	name := base64.StdEncoding.EncodeToString([]byte(secret))
	data, err := json.Marshal(map[string]any{"assertions": []any{map[string]any{"name": name, "passed": false, "failures": []string{"mismatch"}}}, "diff": []string{name + ": mismatch"}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"--json", "--junit", "--github", ""} {
		args := []string{"report"}
		if flag != "" {
			args = append(args, flag)
		}
		args = append(args, path)
		code, out := launchOutput(t, args...)
		if code != 0 || strings.Contains(out, name) || !strings.Contains(out, "[redacted]") {
			t.Errorf("renderer %q: exit %d output %s", flag, code, out)
		}
	}
}
