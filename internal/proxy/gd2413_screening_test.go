package proxy

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestGD2413CassetteMissScreensEncodedPath(t *testing.T) {
	p := New(nil, fault.Config{}, nil)
	defer p.Close()
	p.SetOptions(Options{CassetteUpstream: func(*http.Request) (*http.Response, error) { return nil, nil }})
	secret := "gh" + "p_" + strings.Repeat("X", 36)
	encoded := base64.RawURLEncoding.EncodeToString([]byte(secret))
	w := httptest.NewRecorder()
	p.ServeHTTP(w, localCassetteRequest("GET", "/"+encoded))
	if w.Code != http.StatusBadGateway || strings.Contains(w.Body.String(), encoded) || strings.Contains(p.CassetteFailure().Error(), encoded) {
		t.Fatalf("cassette miss leaked path: %d %s %v", w.Code, w.Body.String(), p.CassetteFailure())
	}
}

func TestGD2413HTTPPreviewRefusesEncodedUTF16(t *testing.T) {
	bus := telemetry.New()
	p := New(nil, fault.Config{}, bus)
	defer p.Close()
	for _, order := range []binary.AppendByteOrder{binary.LittleEndian, binary.BigEndian} {
		wide := order.AppendUint16(nil, 0xfeff)
		for _, ch := range "ordinary text" {
			wide = order.AppendUint16(wide, uint16(ch))
		}
		for _, snippet := range []string{string(wide), base64.StdEncoding.EncodeToString(wide)} {
			p.publishPreview(0, map[string]any{"body_snippet": snippet}, true, false, 0)
			if strings.Contains(string(bus.History(1)[0].Data), `"body_snippet"`) {
				t.Error("UTF-16 preview retained")
			}
		}
	}
}

func TestGD2413FaultStateScreensEncodedCredentials(t *testing.T) {
	p := New(nil, fault.Config{}, nil)
	defer p.Close()
	secret := "gh" + "p_" + strings.Repeat("X", 36)
	encoded := base64.StdEncoding.EncodeToString([]byte(secret))
	ordinary := strings.Repeat("A", 512)
	state := map[string]any{"rules": []any{map[string]any{"id": encoded, "params": map[string]any{encoded: "value", "key": encoded}}, map[string]any{"id": ordinary}}}
	result, err := json.Marshal(p.PublicFaultState(state))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(result), encoded) || !strings.Contains(string(result), ordinary) {
		t.Fatalf("unsafe fault state: %s", result)
	}
}

func TestGD2413RunIDScreeningPreservesSequence(t *testing.T) {
	bus := telemetry.New()
	p := New(nil, fault.Config{}, bus)
	defer p.Close()
	p.SetOptions(Options{CassetteUpstream: func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: http.NoBody}, nil
	}})
	secret := "gh" + "p_" + strings.Repeat("X", 36)
	r := localCassetteRequest("GET", "/")
	r.Header.Set("X-Glitchdeck-Run", secret)
	w := httptest.NewRecorder()
	p.ServeHTTP(w, r)
	if w.Code != 200 || w.Header().Get("X-Glitchdeck-Seq") == "" {
		t.Fatalf("response changed: %d %v", w.Code, w.Header())
	}
	for _, e := range bus.History(100) {
		if strings.Contains(string(e.Data), secret) {
			t.Fatalf("run ID leaked: %s", e.Data)
		}
	}
}

func TestGD2413RunIDScreeningActiveRegistry(t *testing.T) {
	bus := telemetry.New()
	p := New(nil, fault.Config{}, bus)
	defer p.Close()
	secret := "fixture-" + strings.Repeat("s", 32)
	t.Setenv("GD2413_RUN_KEY", secret)
	(signing.Config{SecretEnv: "GD2413_RUN_KEY"}).ObserveSecret(p.SigningSensitive())
	p.publishPreview(0, map[string]any{"run_id": secret}, true, false, 0)
	if strings.Contains(string(bus.History(1)[0].Data), secret) {
		t.Fatal("registered run ID leaked")
	}
	p.publishPreview(0, map[string]any{"run_id": "ordinary-run"}, true, false, 0)
	if !strings.Contains(string(bus.History(1)[0].Data), "ordinary-run") {
		t.Fatal("ordinary run ID removed")
	}
}
