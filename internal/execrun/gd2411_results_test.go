package execrun

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/tape"
)

func TestGD2411ResultCredentialNameScreened(t *testing.T) {
	secret := "AK" + "IA" + strings.Repeat("A", 16)
	var e Envelope
	e.SetResults([]tape.Result{{Name: secret, Failures: []string{"mismatch"}}, {Name: "ordinary", Failures: []string{"failure"}}})
	if e.Assertions[0].Name != "[redacted]" || e.Diff[0] != "[redacted]: mismatch" {
		t.Fatalf("credential name exposed: %+v %+v", e.Assertions, e.Diff)
	}
	if e.Assertions[1].Name != "ordinary" || e.Diff[1] != "ordinary: failure" {
		t.Fatalf("ordinary name changed: %+v %+v", e.Assertions, e.Diff)
	}
}

func TestGD2411InvalidInheritedCertDirectoryWarning(t *testing.T) {
	t.Setenv("SSL_CERT_FILE", "")
	dir := t.TempDir()
	file := filepath.Join(dir, "private-file")
	if err := os.WriteFile(file, []byte("not a directory"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(dir, "private-missing"), file} {
		t.Setenv("SSL_CERT_DIR", path)
		e := Run(context.Background(), tape.Tape{Version: 2, Target: "demo"}, Options{Command: []string{os.Args[0], "-test.run=^$"}, AllowZeroTraffic: true, DetachStdio: true})
		if e.ExitCode != 0 || e.Exec == nil || !strings.Contains(strings.Join(e.Exec.Warnings, "\n"), "ca: ignoring unreadable inherited SSL_CERT_DIR") || strings.Contains(strings.Join(e.Exec.Warnings, "\n"), path) {
			t.Fatalf("exit=%d warnings=%+v", e.ExitCode, e.Exec)
		}
	}
}
