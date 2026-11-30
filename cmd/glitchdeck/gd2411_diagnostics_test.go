package main

import (
	"io"
	"os"
	"strings"
	"testing"
)

func TestGD2411TestFlagDiagnosticsScreened(t *testing.T) {
	secret := "arbitrary-" + "invalid-duration"
	for _, mode := range []string{"passthrough", "replay"} {
		for _, jsonFlag := range []bool{false, true} {
			report := t.TempDir() + "/report.json"
			args := []string{"--mode", mode, "--report", report, "--timeout", secret}
			if jsonFlag {
				args = append([]string{"--json"}, args...)
			}
			out, err := os.CreateTemp(t.TempDir(), "out")
			if err != nil {
				t.Fatal(err)
			}
			defer out.Close()
			diagnostic, err := os.CreateTemp(t.TempDir(), "err")
			if err != nil {
				t.Fatal(err)
			}
			defer diagnostic.Close()
			oldOut, oldErr := os.Stdout, os.Stderr
			os.Stdout, os.Stderr = out, diagnostic
			code := testTape(args)
			os.Stdout, os.Stderr = oldOut, oldErr
			out.Seek(0, io.SeekStart)
			diagnostic.Seek(0, io.SeekStart)
			stdout, _ := io.ReadAll(out)
			stderr, _ := io.ReadAll(diagnostic)
			reportData, reportErr := os.ReadFile(report)
			if mode == "passthrough" && reportErr != nil {
				t.Fatal(reportErr)
			}
			if mode == "replay" && !os.IsNotExist(reportErr) {
				t.Fatalf("unexpected replay report: %v", reportErr)
			}
			if code != 2 || strings.Contains(string(stdout)+string(stderr)+string(reportData), secret) || !strings.Contains(string(stderr), "usage: glitchdeck test") || mode == "passthrough" && !strings.Contains(string(reportData), "usage: glitchdeck test") {
				t.Fatalf("mode=%s json=%v code=%d stdout=%q stderr=%q report=%q", mode, jsonFlag, code, stdout, stderr, reportData)
			}
		}
	}
}

func TestGD2411TestHelpStillPrints(t *testing.T) {
	for _, help := range []string{"-h", "--help"} {
		out, err := os.CreateTemp(t.TempDir(), "help")
		if err != nil {
			t.Fatal(err)
		}
		old := os.Stdout
		os.Stdout = out
		code := testTape([]string{help})
		os.Stdout = old
		out.Seek(0, io.SeekStart)
		data, err := io.ReadAll(out)
		out.Close()
		if err != nil || code != 0 || !strings.Contains(string(data), "usage: glitchdeck test") || !strings.Contains(string(data), "-timeout") {
			t.Fatalf("%s: code=%d output=%q err=%v", help, code, data, err)
		}
	}
}
