package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGD2417ImportedJSONTruncatedTails(t *testing.T) {
	secret := "partial-" + "credential"
	path := filepath.Join(t.TempDir(), "report.json")
	data := `{"exec":{"stdout_tail":"` + secret + `","stdout_truncated":true,"stdout_bytes":100,"stderr_tail":"` + secret + `","stderr_truncated":true,"stderr_bytes":100}}`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	code, out := launchOutput(t, "report", "--json", path)
	if code != 0 || strings.Contains(out, secret) {
		t.Fatalf("exit %d, output %q", code, out)
	}
	var report struct {
		Exec struct {
			StdoutTail string `json:"stdout_tail"`
			StderrTail string `json:"stderr_tail"`
		} `json:"exec"`
	}
	if err := json.Unmarshal([]byte(out), &report); err != nil {
		t.Fatal(err)
	}
	if report.Exec.StdoutTail != "" || report.Exec.StderrTail != "" {
		t.Fatalf("unsafe tails: %+v", report.Exec)
	}
}

func TestGD2417ImportedCurlProxy10(t *testing.T) {
	for _, flag := range []string{"--proxy1.0", "--expand-proxy1.0"} {
		for _, attached := range []bool{false, true} {
			secret := "fixture-" + "password"
			operand := "user:" + secret + "@127.0.0.1:8080"
			args := []string{"curl", flag, operand}
			if attached {
				args = []string{"curl", flag + "=" + operand}
			}
			raw, err := json.Marshal(map[string]any{"exec": map[string]any{"cmd": args}})
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "report.json")
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			code, out := launchOutput(t, "report", "--json", path)
			if code != 0 || strings.Contains(out, secret) {
				t.Fatalf("exit %d, output %q", code, out)
			}
		}
	}
}
