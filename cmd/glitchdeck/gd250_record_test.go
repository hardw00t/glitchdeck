package main

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGD250RecordDefaultAndBlockedDestination(t *testing.T) {
	raw := make([]byte, 18)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	secret := "sk-" + "ant-" + hex.EncodeToString(raw)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(secret)) }))
	defer upstream.Close()
	dir := t.TempDir()
	input, output := filepath.Join(dir, "input.yaml"), filepath.Join(dir, "output.yaml")
	if err := os.WriteFile(input, []byte("version: 2\ntarget: "+upstream.URL+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GD_CASSETTE_TEST_PATH", "/ordinary")
	invoke := func(flags ...string) (int, string) {
		args := []string{"exec", "--json", "--tape", input, "--mode", "record", "--tape-out", output}
		args = append(args, flags...)
		args = append(args, "--", os.Args[0], "-test.run=^TestExecHybridCassette$")
		return launchOutput(t, args...)
	}
	if err := os.WriteFile(output, []byte("sentinel"), 0600); err != nil {
		t.Fatal(err)
	}
	code, report := invoke("--redact-secrets=false")
	data, err := os.ReadFile(output)
	if code != 2 || err != nil || string(data) != "sentinel" || strings.Contains(report, secret) {
		t.Fatalf("blocked destination: code=%d data=%q err=%v report=%s", code, data, err, report)
	}
	if err := os.Remove(output); err != nil {
		t.Fatal(err)
	}
	code, report = invoke("--redact-secrets=false")
	if _, err := os.Stat(output); code != 2 || !os.IsNotExist(err) || strings.Contains(report, secret) {
		t.Fatalf("blocked new destination: code=%d err=%v report=%s", code, err, report)
	}
	for _, flags := range [][]string{nil, {"--redact-secrets=true"}} {
		code, report = invoke(flags...)
		data, err = os.ReadFile(output)
		if code != 0 || err != nil || strings.Contains(string(data), secret) || !strings.Contains(string(data), "REDACTED") || strings.Contains(report, secret) {
			t.Fatalf("redaction: code=%d err=%v report=%s", code, err, report)
		}
	}
}
