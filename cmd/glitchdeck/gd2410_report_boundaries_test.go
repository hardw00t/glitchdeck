package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGD2410ImportedReportCredentialScreening(t *testing.T) {
	secret := "gh" + "p_" + strings.Repeat("a", 36)
	dir := t.TempDir()
	report := filepath.Join(dir, "report.json")
	summary := filepath.Join(dir, "summary.md")
	t.Setenv("GITHUB_STEP_SUMMARY", summary)
	data := map[string]any{"command": "exec", "tape": secret, "exit_code": 0, "ok": true, "summary": map[string]any{"requests_total": 42}, "signing_secret_missing": map[string]uint64{secret: 18446744073709551615}, "diff": []string{secret}, "assertions": []any{map[string]any{"name": secret, "passed": false, "failures": []string{secret}}}, "faults_triggered": []any{map[string]any{"rule_id": secret, "type": "test", "count": 2, "nested": map[string]any{secret: []any{secret, 123}}}}, "error": map[string]any{"code": "FAIL", "message": secret}}
	raw, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(report, raw, 0600); err != nil {
		t.Fatal(err)
	}
	for _, flag := range []string{"", "--json", "--github", "--junit"} {
		args := []string{"report"}
		if flag != "" {
			args = append(args, flag)
		}
		args = append(args, report)
		code, out := launchOutput(t, args...)
		if code != 0 || strings.Contains(out, secret) {
			t.Fatalf("%s: exit %d or credential exposed: %s", flag, code, out)
		}
		if flag == "--json" {
			var value map[string]any
			if err := json.Unmarshal([]byte(out), &value); err != nil {
				t.Fatal(err)
			}
			if value["summary"].(map[string]any)["requests_total"] != float64(42) {
				t.Fatal("numeric value changed")
			}
			if !strings.Contains(out, "18446744073709551615") {
				t.Fatal("large integer changed")
			}
			nested := value["faults_triggered"].([]any)[0].(map[string]any)["nested"].(map[string]any)
			if _, ok := nested["[redacted]"]; !ok {
				t.Fatal("nested credential key not screened")
			}
		}
	}
	text, err := os.ReadFile(summary)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(text), secret) {
		t.Fatal("summary exposed credential")
	}
}
