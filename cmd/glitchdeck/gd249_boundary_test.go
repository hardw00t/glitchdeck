package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGD249V11ProxyTapeDiagnostics(t *testing.T) {
	secret := "fixture-" + strings.Repeat("Q", 24)
	dir := t.TempDir()
	path := filepath.Join(dir, "tape.yaml")
	old := os.Stderr
	defer func() { os.Stderr = old }()

	for _, tc := range []struct{ doc, diagnostic string }{
		{"version: 2\ntarget: demo\nincomplete: true\nincomplete_reason: " + secret + "\n", "incomplete tape"},
		{"version: 2\ntarget: demo\nname: [" + secret + "\n", "invalid tape at line"},
		{"version: 2\ntarget: demo\n" + secret + ": value\n", "invalid tape at line 3"},
	} {
		if os.WriteFile(path, []byte(tc.doc), 0600) != nil {
			t.Fatal("write failed")
		}
		reader, writer, err := os.Pipe()
		if err != nil {
			t.Fatal("opening diagnostic capture failed")
		}
		os.Stderr = writer
		code := run([]string{"proxy", "--json", "--target", "http://127.0.0.1", "--tape", path})
		os.Stderr = old
		writer.Close()
		out, err := io.ReadAll(reader)
		reader.Close()
		if code != 2 || err != nil || strings.Contains(string(out), secret) || !strings.Contains(string(out), tc.diagnostic) {
			t.Fatal("unsafe tape diagnostic")
		}
	}
}

func TestGD249V13ExecPreloadPathFree(t *testing.T) {
	secret := "fixture-" + strings.Repeat("P", 24)
	path := filepath.Join(t.TempDir(), secret)
	for _, mode := range []string{"passthrough", "replay"} {
		code, out := launchOutput(t, "exec", "--json", "--mode", mode, "--target", "http://127.0.0.1/"+secret, "--tape", path, "--", "true")
		if code != 2 || strings.Contains(out, secret) || !strings.Contains(out, "tape setup failed") {
			t.Fatal("preload error exposed path or target")
		}
	}
}
