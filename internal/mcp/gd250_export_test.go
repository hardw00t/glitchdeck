package mcp

import (
	"crypto/rand"
	"encoding/hex"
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

func TestGD250ExportPolicy(t *testing.T) {
	raw := make([]byte, 18)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	secret := "sk-" + "ant-" + hex.EncodeToString(raw)
	s, proxyURL := exportTestServer(t, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(secret)) })
	req, _ := http.NewRequest("GET", proxyURL+"/", nil)
	exportTestRequest(t, req)
	for _, arg := range []string{`{"name":"capture"}`, `{"name":"capture","redact_secrets":true}`} {
		result, err := s.call("tape_export", []byte(arg))
		data, ok := result["yaml"].(string)
		if err != nil || !ok || strings.Contains(data, secret) || !strings.Contains(data, "REDACTED") {
			t.Fatalf("%s: %v %v", arg, result, err)
		}
	}
	result, err := s.call("tape_export", []byte(`{"name":"capture","redact_secrets":false}`))
	if e, ok := result["error"].(map[string]string); err != nil || !ok || e["code"] != "EXPORT_BLOCKED" || strings.Contains(e["message"], secret) {
		t.Fatalf("block: %v %v", result, err)
	}
	_, err = s.call("tape_export", []byte(`{"name":"capture","redact_secrets":"false"}`))
	if err == nil {
		t.Fatal("invalid redaction value accepted")
	}
}

func TestGD250ExecRecordBlocksKnownMaterialBeforeRewriting(t *testing.T) {
	var raw [24]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	secret := "whsec_" + hex.EncodeToString(raw[:])
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(secret))
	}))
	defer upstream.Close()
	t.Setenv("GD2424_RECORD_CHILD", "1")
	t.Setenv("GD2424_RECORD_VALUE", "ordinary")
	const name = "GD250_RECORD_GUARD_KEY"
	t.Setenv(name, secret)
	dir := t.TempDir()
	out := filepath.Join(dir, "capture.yaml")
	if err := os.WriteFile(out, []byte("existing"), 0600); err != nil {
		t.Fatal(err)
	}
	s := NewServer(nil, nil, Options{Workdir: dir, AllowExec: true})
	p := proxy.New(nil, fault.Config{}, s.bus)
	s.setProxy(p)
	defer s.stop()
	(signing.Config{SecretEnv: name}).ObserveSecret(p.SigningSensitive())
	args, err := json.Marshal(map[string]any{
		"tape_yaml": "version: 2\ntarget: " + upstream.URL + "\n",
		"mode":      "record", "tape_out": "capture.yaml",
		"command": []string{os.Args[0], "-test.run=^TestGD2424ExecRecordScreensServerRegistry$"},
	})
	if err != nil {
		t.Fatal(err)
	}
	job, failure, paramErr := s.prepareExec(args)
	if job == nil {
		t.Fatalf("record setup: %v %v", failure, paramErr)
	}
	result := job(t.Context())
	detail, _ := result["error"].(map[string]string)
	data, err := os.ReadFile(out)
	if detail["code"] != "EXPORT_BLOCKED" || strings.Contains(detail["message"], secret) || err != nil || string(data) != "existing" {
		t.Fatal("record export did not block without replacing the destination")
	}
}
