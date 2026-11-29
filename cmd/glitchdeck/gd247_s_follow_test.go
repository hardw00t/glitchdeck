package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGD247_S6_EarlyFailureScreensFilename(t *testing.T) {
	secret := "fixture-" + strings.Repeat("S", 24)
	t.Setenv("GD247_S6_KEY", secret)
	dir := t.TempDir()
	path := filepath.Join(dir, secret+".yaml")
	doc := "version: 2\ntarget: demo\nscript: [{http: {path: /, signing: {scheme: stripe, secret_env: GD247_S6_KEY}}}]\n"
	if err := os.WriteFile(path, []byte(doc), 0600); err != nil {
		t.Fatal("fixture write failed")
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	old := os.Stderr
	defer func() { os.Stderr = old }()
	os.Stderr = w
	code, out := launchOutput(t, "test", "--json", "--mode", "replay", "--report", filepath.Join(dir, "missing", "report"), path)
	w.Close()
	diagnostic, err := io.ReadAll(r)
	if err != nil || code != 2 || strings.Contains(out, secret) || strings.Contains(string(diagnostic), secret) {
		t.Fatal("early failure exposed a sensitive filename")
	}
}

func TestGD247_S12_AggregateDiagnosticsBounded(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "tape.yaml")
	var doc strings.Builder
	doc.WriteString("version: 2\ntarget: demo\nrules:\n")
	for i := range 500 {
		doc.WriteString(fmt.Sprintf("  - id: rule%d%s\n    fault: {type: rate-limit, params: {provider: anthropic, status: 418}}\n", i, strings.Repeat("x", 512)))
	}
	if err := os.WriteFile(path, []byte(doc.String()), 0600); err != nil {
		t.Fatal("fixture write failed")
	}
	out, err := os.CreateTemp(dir, "output")
	if err != nil {
		t.Fatal(err)
	}
	defer out.Close()
	errout, err := os.CreateTemp(dir, "errors")
	if err != nil {
		t.Fatal(err)
	}
	defer errout.Close()
	oldOut, oldErr := os.Stdout, os.Stderr
	defer func() { os.Stdout, os.Stderr = oldOut, oldErr }()
	os.Stdout, os.Stderr = out, errout
	args := []string{"--json"}
	for range 20 {
		args = append(args, path)
	}
	code := validateCommand(args)
	info, err := errout.Stat()
	if err != nil || info.Size() == 0 || info.Size() > 2<<20 || code != 2 {
		t.Fatal("aggregate diagnostics were not bounded")
	}
}
