package main

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGD2417ImportedAssertionNamesJSON(t *testing.T) {
	secret := "gh" + "p_" + strings.Repeat("X", 36)
	name := base64.StdEncoding.EncodeToString([]byte(secret))
	input, err := json.Marshal(map[string]any{"assertions": []any{map[string]any{"name": name}, map[string]any{"name": "ordinary"}}, "diff": []string{name + ": mismatch", "ordinary: failed", "unrelated: diagnostic"}})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "report.json")
	if err := os.WriteFile(path, input, 0600); err != nil {
		t.Fatal(err)
	}
	code, out := launchOutput(t, "report", "--json", path)
	var got struct {
		Assertions []struct {
			Name string `json:"name"`
		} `json:"assertions"`
		Diff []string `json:"diff"`
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatal(err)
	}
	if code != 0 || len(got.Assertions) != 2 || got.Assertions[0].Name != "[redacted]" || got.Assertions[1].Name != "ordinary" || len(got.Diff) != 3 || got.Diff[0] != "[redacted]: mismatch" || got.Diff[1] != "ordinary: failed" || got.Diff[2] != "unrelated: diagnostic" {
		t.Fatalf("exit %d report %s", code, out)
	}
}
