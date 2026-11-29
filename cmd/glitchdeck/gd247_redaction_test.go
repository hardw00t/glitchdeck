package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGD247_R7IncompleteReason(t *testing.T) {
	secret := "gh" + "p_" + strings.Repeat("Z", 36)
	path := filepath.Join(t.TempDir(), "incomplete.yaml")
	doc := "version: 2\ntarget: demo\nincomplete: true\nincomplete_reason: " + secret + "\n"
	if os.WriteFile(path, []byte(doc), 0600) != nil {
		t.Fatal("write failed")
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal("pipe failed")
	}
	defer r.Close()
	old := os.Stderr
	defer func() { os.Stderr = old }()
	os.Stderr = w
	code, out := launchOutput(t, "test", "--json", path)
	w.Close()
	diagnostic, err := io.ReadAll(r)
	if err != nil || code != 2 || strings.Contains(out, secret) || strings.Contains(string(diagnostic), secret) {
		t.Fatal("incomplete reason exposed")
	}
}

func TestGD247_R8ValidateFilename(t *testing.T) {
	secret := "gh" + "p_" + strings.Repeat("X", 36)
	path := filepath.Join(t.TempDir(), secret+".yaml")
	if os.WriteFile(path, []byte("version: 2\ntarget: demo\n"), 0600) != nil {
		t.Fatal("write failed")
	}
	for _, args := range [][]string{{"validate", path}, {"validate", "--json", path}} {
		code, out := launchOutput(t, args...)
		if code != 0 || strings.Contains(out, secret) || !strings.Contains(out, "[redacted]") {
			t.Fatal("filename was not screened")
		}
	}
}

func TestGD247_R9ValidateAllKeysBeforeOutput(t *testing.T) {
	secret := "fixture-" + strings.Repeat("Q", 24)
	t.Setenv("GD247_KEY", secret)
	dir := t.TempDir()
	first := filepath.Join(dir, "first.yaml")
	second := filepath.Join(dir, "second.yaml")
	a := "version: 2\ntarget: demo\nname: " + secret + "\nrules: [{id: " + secret + ", fault: {type: rate-limit, params: {provider: anthropic, status: 418}}}]\n"
	b := "version: 2\ntarget: demo\nscript: [{http: {path: /, signing: {scheme: stripe, secret_env: GD247_KEY}}}]\n"
	if os.WriteFile(first, []byte(a), 0600) != nil || os.WriteFile(second, []byte(b), 0600) != nil {
		t.Fatal("write failed")
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal("pipe failed")
	}
	defer r.Close()
	old := os.Stderr
	defer func() { os.Stderr = old }()
	os.Stderr = w
	code, out := launchOutput(t, "validate", "--json", first, second)
	w.Close()
	warnings, err := io.ReadAll(r)
	if err != nil || code != 0 || strings.Contains(out, secret) || strings.Contains(string(warnings), secret) || !strings.Contains(out, "[redacted]") {
		t.Fatal("later key did not screen earlier output")
	}
}

func TestGD247_R10SignedReportFilename(t *testing.T) {
	secret := "fixture-" + strings.Repeat("K", 24)
	t.Setenv("GD247_RUN_KEY", secret)
	dir := t.TempDir()
	path := filepath.Join(dir, secret+".yaml")
	report := filepath.Join(dir, "report.json")
	doc := "version: 2\ntarget: demo\nscript: [{http: {path: /, signing: {scheme: stripe, secret_env: GD247_RUN_KEY}}}]\n"
	if os.WriteFile(path, []byte(doc), 0600) != nil {
		t.Fatal("write failed")
	}
	code, out := launchOutput(t, "test", "--json", "--report", report, path)
	saved, err := os.ReadFile(report)
	if err != nil || code != 0 || strings.Contains(out, secret) || strings.Contains(string(saved), secret) {
		t.Fatal("run report exposed filename")
	}
}

func TestGD247_R10ObservedSignatureFilename(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	t.Setenv("GD247_OBSERVED_KEY", "fixture-"+strings.Repeat("K", 24))
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Stripe-Signature", "v1="+digest)
	}))
	defer upstream.Close()
	dir := t.TempDir()
	path := filepath.Join(dir, digest+".yaml")
	report := filepath.Join(dir, "report.json")
	doc := "version: 2\ntarget: " + upstream.URL + "\nscript: [{http: {path: /, signing: {scheme: stripe, secret_env: GD247_OBSERVED_KEY}}}]\n"
	if os.WriteFile(path, []byte(doc), 0600) != nil {
		t.Fatal("write failed")
	}
	code, out := launchOutput(t, "test", "--json", "--report", report, path)
	saved, err := os.ReadFile(report)
	if err != nil || code != 0 || strings.Contains(out, digest) || strings.Contains(string(saved), digest) {
		t.Fatal("observed signature appeared in report filename")
	}
}

func TestGD247_R7ReportWriteErrorScreened(t *testing.T) {
	secret := "gh" + "p_" + strings.Repeat("W", 36)
	dir := t.TempDir()
	path := filepath.Join(dir, "invalid.yaml")
	if os.WriteFile(path, []byte("version: 2\nincomplete: true\n"), 0600) != nil {
		t.Fatal("write failed")
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal("pipe failed")
	}
	defer r.Close()
	old := os.Stderr
	defer func() { os.Stderr = old }()
	os.Stderr = w
	code, out := launchOutput(t, "test", "--json", "--report", filepath.Join(dir, secret, "report.json"), path)
	w.Close()
	diagnostic, err := io.ReadAll(r)
	if err != nil || code != 2 || strings.Contains(out, secret) || strings.Contains(string(diagnostic), secret) {
		t.Fatal("report write error exposed credentials")
	}
}

func TestGD247_R10OriginalTargetAuthority(t *testing.T) {
	secret := "fixture-" + strings.Repeat("Q", 24)
	t.Setenv("GD247_AUTHORITY_KEY", secret)
	path := filepath.Join(t.TempDir(), "invalid.yaml")
	doc := "version: 2\ntarget: demo\nincomplete: true\nscript: [{http: {path: /, signing: {scheme: stripe, secret_env: GD247_AUTHORITY_KEY}}}]\n"
	if os.WriteFile(path, []byte(doc), 0600) != nil {
		t.Fatal("write failed")
	}
	code, out := launchOutput(t, "test", "--json", "--target", "http://"+secret+".example", path)
	if code != 2 || !strings.Contains(out, `"target":"[redacted]"`) {
		t.Fatal("original authority was not screened")
	}
}
