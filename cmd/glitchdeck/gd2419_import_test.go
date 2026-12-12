package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGD2419ImportedReportBearerScreening(t *testing.T) {
	secret := "opaque" + "-bearer-value"
	header := "Authorization: Bearer " + secret
	dir := t.TempDir()
	path := filepath.Join(dir, "report.json")
	summary := filepath.Join(dir, "summary")
	t.Setenv("GITHUB_STEP_SUMMARY", summary)
	data, err := json.Marshal(map[string]any{
		"command": "exec", "diff": []string{header},
		"error":                  map[string]any{"code": "failure", "message": header},
		"signing_secret_missing": map[string]int{header: 2},
		"faults_triggered":       []any{map[string]any{"rule_id": header, "nested": map[string]any{header: []any{header}}}},
		"assertions":             []any{map[string]any{"name": header, "failures": []string{header}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"", "--json", "--github", "--junit"} {
		args := []string{"report"}
		if flag != "" {
			args = append(args, flag)
		}
		code, output := launchOutput(t, append(args, path)...)
		if code != 0 || strings.Contains(output, secret) {
			t.Fatalf("%s: exit %d, output %s", flag, code, output)
		}
		if flag == "--json" {
			var report map[string]any
			if err := json.Unmarshal([]byte(output), &report); err != nil {
				t.Fatal(err)
			}
			missing := report["signing_secret_missing"].(map[string]any)
			if missing["[redacted]"] != float64(2) {
				t.Fatalf("missing counts: %#v", missing)
			}
			nested := report["faults_triggered"].([]any)[0].(map[string]any)["nested"].(map[string]any)
			if _, ok := nested["[redacted]"]; !ok {
				t.Fatalf("nested key not screened: %#v", nested)
			}
		}
	}
	output, err := os.ReadFile(summary)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(output), secret) {
		t.Fatal("summary exposed bearer credential")
	}
}

func TestGD2419ImportedReportProxyURL(t *testing.T) {
	for _, tc := range []struct{ input, want string }{
		{"http://user:password@127.0.0.1:8080/path?token=private#fragment", "http://127.0.0.1:8080"},
		{"http://[::1]:8080", "http://[::1]:8080"},
		{"http://:8080/path", ""},
		{"http://127.0.0.1:bad/path", ""},
		{"http://127.0.0.1:65536/path", ""},
		{"http://127.0.0.1:/path", ""},
		{"/relative/path", ""},
	} {
		t.Run(tc.input, func(t *testing.T) {
			data, err := json.Marshal(map[string]any{"exec": map[string]any{"proxy_url": tc.input}})
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "report.json")
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			code, output := launchOutput(t, "report", "--json", path)
			if code != 0 {
				t.Fatalf("exit %d: %s", code, output)
			}
			var report struct {
				Exec struct {
					ProxyURL string `json:"proxy_url"`
				} `json:"exec"`
			}
			if err := json.Unmarshal([]byte(output), &report); err != nil {
				t.Fatal(err)
			}
			if report.Exec.ProxyURL != tc.want {
				t.Fatalf("proxy URL = %q, want %q", report.Exec.ProxyURL, tc.want)
			}
		})
	}
}
