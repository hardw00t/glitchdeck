package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/execrun"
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

func TestGD2410ImportedReportTypedAliasesAndCommand(t *testing.T) {
	secret := "gh" + "p_" + strings.Repeat("b", 36)
	password := "ordinary" + "-password"
	raw := `{"tape":"` + secret + `","tape":null,"diff":["` + secret + `"],"DIFF":["clean"],"exec":{"cmd":["curl","--user","name:` + password + `"]},"EXEC":{"stdout_tail":"` + secret + `"},"signing_secret_missing":{"` + secret + `":2,"[redacted]":3,"` + "gh" + "p_" + strings.Repeat("c", 36) + `":4}}`
	var e execrun.Envelope
	if err := decodeImportedReport([]byte(raw), &e); err != nil {
		t.Fatal(err)
	}
	output, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(output), secret) || strings.Contains(string(output), password) {
		t.Fatalf("import exposed credential: %s", output)
	}
	if e.Tape != "[redacted]" {
		t.Fatal("duplicate tape members bypassed screening")
	}
	if e.SigningSecretMissing["[redacted]"] != 9 || len(e.SigningSecretMissing) != 1 {
		t.Fatalf("missing counts lost: %#v", e.SigningSecretMissing)
	}
	if e.Exec == nil || len(e.Exec.Cmd) != 3 || e.Exec.Cmd[2] != "[redacted]" {
		t.Fatalf("command not screened: %#v", e.Exec)
	}
	if len(e.Diff) != 1 || e.Diff[0] != "clean" {
		t.Fatalf("typed duplicate semantics changed: %#v", e.Diff)
	}
}

func TestGD2410ImportedReportClean(t *testing.T) {
	var e execrun.Envelope
	err := decodeImportedReport([]byte(`{"exec":{"cmd":["curl","--user-agent","client"]},"signing_secret_missing":{"NAME":2},"diff":["clean"]}`), &e)
	if err != nil {
		t.Fatal(err)
	}
	if e.Exec == nil || len(e.Exec.Cmd) != 3 || e.Exec.Cmd[2] != "client" || e.SigningSecretMissing["NAME"] != 2 || len(e.Diff) != 1 || e.Diff[0] != "clean" {
		t.Fatalf("clean report changed: %#v", e)
	}
}
