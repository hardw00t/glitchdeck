package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func gd2412Run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	out, err := os.CreateTemp(t.TempDir(), "stdout")
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	diag, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	defer diag.Close()
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = out, diag
	code := run(args)
	os.Stdout, os.Stderr = oldOut, oldErr
	out.Seek(0, io.SeekStart)
	diag.Seek(0, io.SeekStart)
	stdout, _ := io.ReadAll(out)
	stderr, _ := io.ReadAll(diag)
	return code, string(stdout), string(stderr)
}

func TestGD2412ExecDecoderDiagnostics(t *testing.T) {
	secret := "credential-" + "sensitive-value-123"
	path := filepath.Join(t.TempDir(), "tape.yaml")
	if err := os.WriteFile(path, []byte("version: 2\ntarget: demo\n"+secret+": true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{"passthrough", "replay"} {
		for _, jsonOutput := range []bool{false, true} {
			report := filepath.Join(t.TempDir(), "report.json")
			args := []string{"exec", "--mode", mode, "--tape", path, "--report", report}
			if jsonOutput {
				args = append(args, "--json")
			}
			args = append(args, "--", "true")
			code, stdout, stderr := gd2412Run(t, args...)
			data, err := os.ReadFile(report)
			if err != nil {
				t.Fatal(err)
			}
			output := stdout + stderr + string(data)
			if code != 2 || strings.Contains(output, secret) || !strings.Contains(output, "invalid tape") || !strings.Contains(string(data), "TAPE_INVALID") {
				t.Fatalf("mode=%s json=%v code=%d stdout=%q stderr=%q report=%q", mode, jsonOutput, code, stdout, stderr, data)
			}
			if jsonOutput && !strings.Contains(stdout, "TAPE_INVALID") || !jsonOutput && !strings.Contains(stderr, "invalid tape") {
				t.Fatalf("missing diagnostic: %q %q", stdout, stderr)
			}
		}
	}
}

func TestGD2412FlagDiagnosticsAndHelp(t *testing.T) {
	secret := "credential-" + "invalid-operand-123"
	for _, command := range []string{"exec", "proxy", "demo"} {
		for _, jsonOutput := range []bool{false, true} {
			args := []string{command}
			if jsonOutput {
				args = append(args, "--json")
			}
			if command == "exec" {
				args = append(args, "--timeout", secret, "--", "true")
			} else {
				args = append(args, "--seed", secret)
			}
			code, stdout, stderr := gd2412Run(t, args...)
			if code != 2 || strings.Contains(stdout+stderr, secret) || !strings.Contains(stdout+stderr, "usage: glitchdeck "+command) {
				t.Fatalf("command=%s json=%v code=%d stdout=%q stderr=%q", command, jsonOutput, code, stdout, stderr)
			}
		}
		for _, help := range []string{"-h", "--help"} {
			code, stdout, stderr := gd2412Run(t, command, help)
			if code != 0 || !strings.Contains(stdout, "usage: glitchdeck "+command) || !strings.Contains(stdout, "-tape") {
				t.Fatalf("command=%s help=%s code=%d stdout=%q stderr=%q", command, help, code, stdout, stderr)
			}
		}
	}
}

func TestGD2412ExecFlagReportIsScreened(t *testing.T) {
	secret := "credential-" + "invalid-duration-456"
	for _, mode := range []string{"passthrough", "replay", "record"} {
		report := filepath.Join(t.TempDir(), "report.json")
		code, stdout, stderr := gd2412Run(t, "exec", "--mode", mode, "--report", report, "--timeout", secret, "--", "true")
		data, err := os.ReadFile(report)
		if mode == "passthrough" && err != nil {
			t.Fatal(err)
		}
		if mode != "passthrough" && !os.IsNotExist(err) {
			t.Fatalf("unexpected %s report: %v", mode, err)
		}
		if code != 2 || strings.Contains(stdout+stderr+string(data), secret) {
			t.Fatalf("mode=%s code=%d stdout=%q stderr=%q report=%q", mode, code, stdout, stderr, data)
		}
	}
}
