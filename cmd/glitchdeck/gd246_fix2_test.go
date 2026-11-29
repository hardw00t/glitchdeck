package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// S6: fresh signing keys must not appear as public validation labels.
func TestValidateScreensConfiguredFreshKeyLabels(t *testing.T) {
	fresh := "fixture-" + strings.Repeat("F", 24)
	preserve := "fixture-" + strings.Repeat("P", 24)
	t.Setenv("GD246_VALIDATE_FRESH", fresh)
	t.Setenv("GD246_VALIDATE_PRESERVE", preserve)
	path := filepath.Join(t.TempDir(), "warning.yaml")
	doc := "version: 2\ntarget: demo\nname: " + fresh + "\nrules:\n" +
		"  - {id: replay, enabled: false, fault: {type: dup-webhook, params: {signing: {scheme: stripe, secret_env: GD246_VALIDATE_FRESH}}}}\n" +
		"  - {id: " + fresh + ", fault: {type: rate-limit, params: {provider: anthropic, status: 418}}}\n" +
		"  - {id: " + preserve + ", fault: {type: rate-limit, params: {provider: anthropic, status: 418}}}\n" +
		"script: [{name: replay, http: {path: /, signing: {scheme: stripe, mode: preserve, secret_env: GD246_VALIDATE_PRESERVE}}}]\n"
	if err := os.WriteFile(path, []byte(doc), 0600); err != nil {
		t.Fatal(err)
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	old := os.Stderr
	defer func() { os.Stderr = old }()
	os.Stderr = writer
	code, out := launchOutput(t, "validate", "--json", path)
	writer.Close()
	diagnostic, err := io.ReadAll(reader)
	warnings := string(diagnostic)
	if err != nil || code != 0 || strings.Contains(out, fresh) || strings.Contains(warnings, fresh) ||
		!strings.Contains(out, `"name":"[redacted]"`) || !strings.Contains(warnings, "rules[1]:") ||
		!strings.Contains(warnings, "rules[2] ("+preserve+"):") {
		t.Fatal("validation did not distinguish fresh and preserve signing labels")
	}
}
