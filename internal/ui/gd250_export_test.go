package ui

import (
	"crypto/rand"
	"encoding/hex"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestGD250ExportPolicy(t *testing.T) {
	target, _ := proxy.ParseTarget("http://127.0.0.1:3000")
	bus := telemetry.New()
	p := proxy.New(target, fault.Config{Seed: 1}, bus)
	defer p.Close()
	recording := NewRecorder()
	recording.Start(p)
	recording.rec.shouldCaptureResponse(1)
	recording.rec.request(proxy.Record{Seq: 1, At: time.Now(), Method: "GET", Path: "/"})
	raw := make([]byte, 18)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	secret := "sk-" + "ant-" + hex.EncodeToString(raw)
	recording.rec.response(proxy.ResponseRecord{Seq: 1, Status: 200, Body: []byte(secret)})
	h := New(p, bus, Options{Target: target.String(), Recording: recording})
	for _, tc := range []struct {
		query  string
		status int
	}{{"", 200}, {"?redact_secrets=true", 200}, {"?redact_secrets=false", 400}, {"?redact_secrets=invalid", 400}, {"?redact_secrets=true&redact_secrets=false", 400}} {
		req := httptest.NewRequest("GET", "/api/tape/export"+tc.query, nil)
		req.Host, req.RemoteAddr = "localhost", "127.0.0.1:12345"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != tc.status || strings.Contains(w.Body.String(), secret) || tc.status == 200 && !strings.Contains(w.Body.String(), "REDACTED") {
			t.Fatalf("%s: %d %s", tc.query, w.Code, w.Body.String())
		}
	}
	req := httptest.NewRequest("GET", "/api/tape/export", nil)
	req.Host, req.RemoteAddr = "localhost", "127.0.0.1:12345"
	req.URL.RawQuery = "redact_secrets=%zz"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 400 || strings.Contains(w.Body.String(), secret) {
		t.Fatalf("malformed query: %d %s", w.Code, w.Body.String())
	}
}

func TestGD250StoppedExportBlocksNewlyRegisteredSigningMaterial(t *testing.T) {
	target, _ := proxy.ParseTarget("http://127.0.0.1:3000")
	bus := telemetry.New()
	p := proxy.New(target, fault.Config{}, bus)
	defer p.Close()
	recording := NewRecorder()
	recording.Start(p)
	recording.rec.shouldCaptureResponse(1)
	recording.rec.request(proxy.Record{Seq: 1, At: time.Now(), Method: "GET", Path: "/"})
	var raw [24]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	secret := "whsec_" + hex.EncodeToString(raw[:])
	recording.rec.response(proxy.ResponseRecord{Seq: 1, Status: 200, Body: []byte(secret)})
	recording.Stop()
	const name = "GD250_LATE_SIGNING_KEY"
	t.Setenv(name, secret)
	(signing.Config{SecretEnv: name}).ObserveSecret(p.SigningSensitive())
	h := New(p, bus, Options{Target: target.String(), Recording: recording})
	req := httptest.NewRequest("GET", "/api/tape/export", nil)
	req.Host, req.RemoteAddr = "localhost", "127.0.0.1:12345"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 400 || strings.Contains(w.Body.String(), secret) || w.Header().Get("Content-Disposition") != "" {
		t.Fatal("export published material registered after recording stopped")
	}
}
