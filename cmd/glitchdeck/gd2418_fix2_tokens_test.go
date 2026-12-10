package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGD2418Fix2ImportedSlackRotatingTokens(t *testing.T) {
	for _, prefix := range []string{"xo" + "xe-", "xo" + "xe.xo" + "xb-", "xo" + "xe.xo" + "xp-"} {
		token := prefix + "1234567890-abcdefghij"
		data, err := json.Marshal(map[string]any{"diff": []string{"credential " + token}})
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(t.TempDir(), "report.json")
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		code, out := launchOutput(t, "report", "--json", path)
		if code != 0 || strings.Contains(out, token) || !strings.Contains(out, "[redacted]") {
			t.Errorf("prefix %q: exit %d output %s", prefix, code, out)
		}
	}
}
