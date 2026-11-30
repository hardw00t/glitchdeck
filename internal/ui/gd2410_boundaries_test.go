package ui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestGD2410StateTargetAuthority(t *testing.T) {
	target, _ := proxy.ParseTarget("http://127.0.0.1:3000")
	bus := telemetry.New()
	secret := "fixture-" + strings.Repeat("z", 24)
	p := proxy.New(target, fault.Config{Rules: []fault.Rule{{
		ID:    "fixture",
		Match: fault.Match{PathPrefix: "/" + secret},
		Fault: fault.Fault{Type: "delay", Params: map[string]any{"fixture": secret}},
	}}}, bus)
	defer p.Close()
	t.Setenv("GD2410_STATE_SECRET", secret)
	(signing.Config{SecretEnv: "GD2410_STATE_SECRET"}).ObserveSecret(p.SigningSensitive())
	h := New(p, bus, Options{Target: "http://user:" + secret + "@127.0.0.1:3000/private?key=" + secret})
	req := httptest.NewRequest("GET", "/api/state", nil)
	req.Host, req.RemoteAddr = "127.0.0.1", "127.0.0.1:1234"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != 200 || strings.Contains(w.Body.String(), secret) || strings.Contains(w.Body.String(), "/private") || !strings.Contains(w.Body.String(), `"target":"http://127.0.0.1:3000"`) || !strings.Contains(w.Body.String(), `"path_prefix":null`) {
		t.Fatal("state leaked a target or rule value, or lost the target authority")
	}
}

func TestGD2410StateScreensCredentialPatterns(t *testing.T) {
	target, _ := proxy.ParseTarget("http://127.0.0.1:3000")
	token := "gh" + "p_" + strings.Repeat("Z", 36)
	bus := telemetry.New()
	p := proxy.New(target, fault.Config{Rules: []fault.Rule{{
		ID: "fixture", Match: fault.Match{PathPrefix: "/" + token},
		Fault: fault.Fault{Type: "delay", Params: map[string]any{token: "otherwise safe", "safe": "retained"}},
	}}}, bus)
	t.Cleanup(p.Close)
	h := New(p, bus, Options{Target: target.String()})
	t.Setenv("GD2410_RULE_FIXTURE", "fixture-"+strings.Repeat("k", 24))
	for _, active := range []bool{false, true} {
		if active {
			(signing.Config{SecretEnv: "GD2410_RULE_FIXTURE"}).ObserveSecret(p.SigningSensitive())
		}
		req := httptest.NewRequest(http.MethodGet, "/api/state", nil)
		req.Host, req.RemoteAddr = "127.0.0.1", "127.0.0.1:1234"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != 200 || strings.Contains(w.Body.String(), token) || !strings.Contains(w.Body.String(), `"safe":"retained"`) {
			t.Errorf("incorrect state rule screening (active=%t)", active)
		}
	}
}

func TestGD2410RecordingDropsSubscriptionKey(t *testing.T) {
	target, _ := proxy.ParseTarget("http://127.0.0.1:3000")
	p := proxy.New(target, fault.Config{}, telemetry.New())
	defer p.Close()
	recording := NewRecorder()
	recording.Start(p)
	recording.rec.shouldCaptureResponse(1)
	secret := "fixture-" + strings.Repeat("k", 24)
	header := http.Header{"Ocp-Apim-Subscription-Key": {secret}, "Location": {"http://user:pass@127.0.0.1/path?token=" + secret}}
	recording.rec.request(proxy.Record{Seq: 1, At: time.Now(), Method: "GET", Path: "/", Header: header})
	recording.rec.response(proxy.ResponseRecord{Seq: 1, Status: 200, Header: header})
	entry := recording.rec.entries[0]
	if _, ok := entry.http.Headers["Ocp-Apim-Subscription-Key"]; ok {
		t.Fatal("request key captured")
	}
	if _, ok := entry.cassette.Response.Headers["Ocp-Apim-Subscription-Key"]; ok {
		t.Fatal("response key captured")
	}
	for _, v := range []string{entry.http.Headers["Location"], entry.cassette.Response.Headers["Location"]} {
		if strings.Contains(v, secret) || strings.Contains(v, "user:pass") || !strings.Contains(v, "/path") {
			t.Fatalf("redirect not sanitized: %q", v)
		}
	}
}

func TestGD2410RecordedPathRedactsClientSecret(t *testing.T) {
	var r recorder
	r.start(0, 0, fault.Config{})
	r.request(proxy.Record{Seq: 1, Method: "GET", Path: "/?client_secret=" + "fake-query" + "#" + "fake-suffix"})
	if got := r.entries[0].http.Path; got != "/?client_secret=REDACTED" {
		t.Fatal("recorded path retained a suffix after a raw hash in a query value")
	}
}
