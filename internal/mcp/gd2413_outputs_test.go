package mcp

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/signing"
)

func TestGD2413ExportScreensPaths(t *testing.T) {
	s, _ := exportTestServer(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	secret := "fixture-" + strings.Repeat("X", 36)
	t.Setenv("GD2413_EXPORT_KEY", secret)
	(signing.Config{SecretEnv: "GD2413_EXPORT_KEY"}).ObserveSecret(s.p.SigningSensitive())
	for _, path := range []string{secret + ".yaml", filepath.Join(secret, "missing.yaml")} {
		raw, _ := json.Marshal(map[string]string{"name": "capture", "out_path": path})
		result, _ := s.call("tape_export", raw)
		encoded, _ := json.Marshal(result)
		if strings.Contains(string(encoded), secret) || result["error"] == nil {
			t.Fatalf("unsafe export response: %s", encoded)
		}
	}
	if _, err := os.Stat(filepath.Join(s.opts.Workdir, secret+".yaml")); !os.IsNotExist(err) {
		t.Fatalf("sensitive destination was written: %v", err)
	}
	sensitiveDir := filepath.Join(s.opts.Workdir, secret)
	if err := os.Mkdir(sensitiveDir, 0700); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]string{"name": "capture", "out_path": filepath.Join(sensitiveDir, "nested.yaml")})
	result, _ := s.call("tape_export", raw)
	encoded, _ := json.Marshal(result)
	if strings.Contains(string(encoded), secret) || result["error"] == nil {
		t.Fatalf("unsafe absolute path response: %s", encoded)
	}
	if err := os.Mkdir(filepath.Join(s.opts.Workdir, "directory.yaml"), 0700); err != nil {
		t.Fatal(err)
	}
	result, _ = s.call("tape_export", []byte(`{"name":"capture","out_path":"directory.yaml"}`))
	if problem, ok := result["error"].(map[string]string); !ok || problem["message"] != "invalid output path" {
		t.Fatalf("filesystem error was not screened: %v", result)
	}
	if err := os.Symlink(s.opts.Workdir, filepath.Join(s.opts.Workdir, secret+"-alias")); err == nil {
		raw, _ := json.Marshal(map[string]string{"name": "capture", "out_path": filepath.Join(secret+"-alias", "alias.yaml")})
		result, _ = s.call("tape_export", raw)
		if problem, ok := result["error"].(map[string]string); !ok || problem["message"] != "invalid output path" {
			t.Fatal("sensitive alias was not rejected")
		}
	}
	result, _ = s.call("tape_export", []byte(`{"name":"capture","out_path":"safe.yaml"}`))
	base, err := filepath.EvalSymlinks(s.opts.Workdir)
	if err != nil {
		t.Fatal(err)
	}
	if result["out_path"] != filepath.Join(base, "safe.yaml") || result["tape_path"] != "safe.yaml" {
		t.Fatalf("safe export: %v", result)
	}
}

func TestGD2413ExportRejectsEncodedSecretPaths(t *testing.T) {
	s, _ := exportTestServer(t, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	secret := "fixture-" + strings.Repeat("X", 36)
	t.Setenv("GD2413_ENCODED_PATH_KEY", secret)
	(signing.Config{SecretEnv: "GD2413_ENCODED_PATH_KEY"}).ObserveSecret(s.p.SigningSensitive())
	encoded := base64.RawURLEncoding.EncodeToString([]byte(secret))
	dir := filepath.Join(s.opts.Workdir, encoded)
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, filepath.Join(s.opts.Workdir, "alias")); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(encoded, "capture.yaml"), filepath.Join("alias", "capture.yaml")} {
		raw, _ := json.Marshal(map[string]string{"name": "capture", "out_path": path})
		result, _ := s.call("tape_export", raw)
		if problem, ok := result["error"].(map[string]string); !ok || problem["code"] != "INVALID_PATH" || problem["message"] != "invalid output path" {
			t.Fatalf("encoded secret path accepted: %v", result)
		}
		if _, err := os.Stat(filepath.Join(dir, "capture.yaml")); !os.IsNotExist(err) {
			t.Fatalf("encoded secret destination was written: %v", err)
		}
	}
	raw := []byte(`{"name":"capture","out_path":"100%.yaml"}`)
	result, _ := s.call("tape_export", raw)
	if result["tape_path"] != "100%.yaml" {
		t.Fatalf("ordinary output path was rejected: %v", result["error"])
	}
}

func TestGD2413UnknownArgumentDoesNotEchoKey(t *testing.T) {
	secret := "fixture-" + strings.Repeat("X", 36)
	err := validateSchema(object(schema{"match": object(schema{"method": scalar("string")})}), map[string]any{"match": map[string]any{secret: true}}, "arguments")
	if err == nil || err.Field != "arguments.match" || err.Reason != "unknown_field" || len(err.Allowed) == 0 {
		t.Fatalf("unexpected error: %#v", err)
	}
	encoded, _ := json.Marshal(err)
	if strings.Contains(string(encoded), secret) {
		t.Fatalf("key leaked: %s", encoded)
	}
	empty := validArgs("proxy_stop", []byte(`{"`+secret+`":true}`))
	encoded, _ = json.Marshal(empty)
	if !strings.Contains(string(encoded), `"allowed":[]`) || strings.Contains(string(encoded), secret) {
		t.Fatal("unexpected field diagnostic must list the empty set of allowed fields")
	}
	unknown := validArgs(secret, []byte(`{}`))
	if unknown == nil || unknown.Field != "name" || unknown.Reason != "unknown_tool" || len(unknown.Allowed) == 0 {
		t.Fatalf("unknown tool: %#v", unknown)
	}
}

func TestGD2413TapeRunFaultIDUsesLiveRegistry(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	s := NewServer(nil, nil, Options{})
	s.p = proxy.New(nil, fault.Config{}, s.bus)
	t.Cleanup(s.p.Close)
	secret := "fixture-" + strings.Repeat("Y", 36)
	t.Setenv("GD2413_TAPE_FAULT_KEY", secret)
	(signing.Config{SecretEnv: "GD2413_TAPE_FAULT_KEY"}).ObserveSecret(s.p.SigningSensitive())
	doc := "version: 2\ntarget: " + upstream.URL + "\nrules: [{id: " + secret + ", enabled: true, fault: {type: dup-webhook, params: {count: 2, delay_ms: 0}}}]\nscript: [{http: {method: POST, path: /hook}}]\n"
	raw, _ := json.Marshal(map[string]string{"tape_yaml": doc})
	run, _, problem := s.prepareTapeRun(raw)
	if problem != nil || run == nil {
		t.Fatal("could not prepare tape fixture")
	}
	result := run(t.Context())
	faults, ok := result["faults_triggered"].([]any)
	if !ok || len(faults) != 1 {
		t.Fatalf("expected one triggered fault, got %v", result)
	}
	if got := faults[0].(map[string]any)["rule_id"]; got != "[redacted]" {
		t.Fatal("public rule ID did not use live registry")
	}
}
