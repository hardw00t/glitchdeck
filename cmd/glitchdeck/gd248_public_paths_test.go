package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGD248_T12_ExecIncompleteError(t *testing.T) {
	secret := "fixture-" + strings.Repeat("I", 24)
	path := filepath.Join(t.TempDir(), "tape.yaml")
	if os.WriteFile(path, []byte("version: 2\ntarget: demo\nincomplete: true\nincomplete_reason: "+secret+"\n"), 0600) != nil {
		t.Fatal("write failed")
	}
	code, out := launchOutput(t, "exec", "--json", "--tape", path, "--", "true")
	if code != 2 || strings.Contains(out, secret) || strings.Contains(out, "[redacted]") || !strings.Contains(out, `"message":"incomplete tape"`) {
		t.Fatal("incomplete exec error was not fixed")
	}
}

func TestGD248_T14_ExecReportFailurePathFree(t *testing.T) {
	secret := "fixture-" + strings.Repeat("R", 24)
	dir := t.TempDir()
	path := filepath.Join(dir, "tape.yaml")
	t.Setenv("GD248_REPORT_KEY", secret)
	if os.WriteFile(path, []byte("version: 2\ntarget: demo\nscript: [{http: {path: /, signing: {scheme: stripe, secret_env: GD248_REPORT_KEY}}}]\n"), 0600) != nil {
		t.Fatal("write failed")
	}
	report := filepath.Join(dir, secret)
	if os.Mkdir(report, 0700) != nil {
		t.Fatal("could not create directory fixture")
	}
	for _, mode := range []string{"passthrough", "replay"} {
		code, out := launchOutput(t, "exec", "--json", "--mode", mode, "--tape", path, "--report", report, "--allow-zero-traffic", "--", "true")
		if code != 3 || strings.Contains(out, secret) || !strings.Contains(out, "TAPE_IO") || !strings.Contains(out, "could not write report") {
			t.Fatal("report error was not path-free")
		}
	}
}
