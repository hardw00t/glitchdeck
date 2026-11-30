package proxy

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestGD2413JSONRequestPreviewCredentialNames(t *testing.T) {
	bus := telemetry.New()
	p := New(nil, fault.Config{}, bus)
	defer p.Close()
	p.SetOptions(Options{CassetteUpstream: func(r *http.Request) (*http.Response, error) {
		_, _ = io.Copy(io.Discard, r.Body)
		return &http.Response{StatusCode: http.StatusNoContent, Header: make(http.Header), Body: http.NoBody}, nil
	}})
	secret := "fixture-" + "opaque"
	for _, tc := range []struct {
		body    string
		visible bool
	}{
		{`{"items":[{"user[pass\u0077ord]":"` + secret + `"}]}`, false},
		{`{"token":"` + secret + `","token":""}`, false},
		{`{"password":"` + secret + `",`, false},
		{`{"note":"` + base64.StdEncoding.EncodeToString([]byte(`{"password":"`+secret+`"}`)) + `"}`, false},
		{`{"password":"","note":"ordinary"}`, true},
	} {
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/check", strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		p.ServeHTTP(w, req)
		var fields map[string]any
		if err := json.Unmarshal(bus.History(1)[0].Data, &fields); err != nil || w.Code != http.StatusNoContent {
			t.Fatalf("request status %d, event decode: %v", w.Code, err)
		}
		if snippet, ok := fields["body_snippet"]; ok != tc.visible || ok && snippet != tc.body {
			t.Error("JSON preview did not preserve only the ordinary body")
		}
	}
}

func TestGD2413UnsignedHistoryScreensFaultIDs(t *testing.T) {
	bus := telemetry.New()
	p := New(nil, fault.Config{}, bus)
	defer p.Close()
	secret := "gh" + "p_" + strings.Repeat("X", 36)
	for _, field := range []string{"rule_id", "fault_id"} {
		for _, id := range []string{secret, base64.RawURLEncoding.EncodeToString([]byte(secret))} {
			bus.Publish("http_req", map[string]any{field: id, "applied": true})
			if data := string(bus.History(1)[0].Data); strings.Contains(data, id) || !strings.Contains(data, `"applied":true`) {
				t.Errorf("unsigned event did not screen %s", field)
			}
		}
		bus.Publish("http_req", map[string]any{field: "ordinary-fault"})
		if !strings.Contains(string(bus.History(1)[0].Data), "ordinary-fault") {
			t.Errorf("ordinary %s was removed", field)
		}
	}
}

func TestGD2413EncodedRunIDPublicationAndReadback(t *testing.T) {
	bus := telemetry.New()
	p := New(nil, fault.Config{}, bus)
	defer p.Close()
	secret := "fixture-" + strings.Repeat("s", 32)
	encoded := base64.RawURLEncoding.EncodeToString([]byte(secret))
	p.publishPreview(0, map[string]any{"run_id": encoded}, true, false, 0)
	if !strings.Contains(string(bus.History(1)[0].Data), encoded) {
		t.Fatal("unregistered ordinary-looking label should be preserved")
	}
	t.Setenv("GD2413_FF_RUN_KEY", secret)
	(signing.Config{SecretEnv: "GD2413_FF_RUN_KEY"}).ObserveSecret(p.SigningSensitive())
	if strings.Contains(string(bus.History(1)[0].Data), encoded) {
		t.Error("encoded label survived history filtering after registration")
	}
	_, events, unsubscribe := bus.Subscribe()
	defer unsubscribe()
	p.publishPreview(0, map[string]any{"run_id": encoded}, true, false, 0)
	select {
	case e := <-events:
		if strings.Contains(string(e.Data), encoded) {
			t.Error("encoded label reached live subscriber")
		}
	default:
		t.Fatal("no preview reached subscriber")
	}
}

func TestGD2413UnsignedCassetteMissScreensMethod(t *testing.T) {
	p := New(nil, fault.Config{}, nil)
	defer p.Close()
	p.SetOptions(Options{CassetteUpstream: func(*http.Request) (*http.Response, error) { return nil, nil }})
	secret := "gh" + "p_" + strings.Repeat("X", 36)
	t.Setenv("GD2413_CASSETTE_METHOD", secret)
	w := httptest.NewRecorder()
	p.ServeHTTP(w, localCassetteRequest(secret, "/ordinary"))
	failure := p.CassetteFailure()
	if w.Code != http.StatusBadGateway || failure == nil || strings.Contains(w.Body.String()+failure.Error(), secret) || !strings.Contains(w.Body.String(), "[redacted]") {
		t.Fatal("unsigned cassette miss did not replace the sensitive method")
	}
	(signing.Config{SecretEnv: "GD2413_CASSETTE_METHOD"}).ObserveSecret(p.SigningSensitive())
	if got := p.failCassette("cassette_miss", secret, "/ordinary"); got.Method != "" {
		t.Error("registered method did not retain the existing omission")
	}
}

func TestGD2413FaultLabelsKeepOrdinaryIDs(t *testing.T) {
	for _, id := range []string{"stream-reset", "stripe-limit", "checkout-500", "duplicate", "rate-limit"} {
		if UnsafeFaultLabel(nil, id) {
			t.Fatalf("ordinary fault label %q was screened", id)
		}
	}
	token := "ghp_" + strings.Repeat("A1b2C3d4E5", 3) + "f6G7h8"
	if !UnsafeFaultLabel(nil, base64.StdEncoding.EncodeToString([]byte(token))) {
		t.Fatal("encoded credential label was not screened")
	}
}
