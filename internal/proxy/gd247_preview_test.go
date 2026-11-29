package proxy

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestGD247_R1_HistoryOmitsEncodedSigningMaterial(t *testing.T) {
	const env = "GD247_FAKE_PREVIEW_KEY"
	key := strings.Repeat("fake-preview-??", 2) + "!"
	t.Setenv(env, key)
	bus := telemetry.New()
	p := New(nil, fault.Config{}, bus)
	defer p.Close()

	standard := base64.StdEncoding.EncodeToString([]byte(key))
	urlSafe := base64.RawURLEncoding.EncodeToString([]byte(key))
	folded := urlSafe[:11] + "\r\n\t" + urlSafe[11:]
	for i, value := range []string{standard, urlSafe, folded, "ordinary"} {
		if i == 1 {
			(signing.Config{SecretEnv: env}).ObserveSecret(p.SigningSensitive())
		}
		body, err := json.Marshal(map[string]string{"value": value})
		if err != nil {
			t.Fatal("cannot encode preview fixture")
		}
		p.publishPreview(0, map[string]any{"body_snippet": string(body)}, true, false, 0)
	}
	form := url.Values{"value": {standard}}.Encode()
	p.publishPreview(0, map[string]any{"body_snippet": form}, true, true, 0)
	events := bus.History(0)
	if len(events) != 5 {
		t.Fatal("history lost request events")
	}
	for i, event := range events {
		var fields map[string]json.RawMessage
		if json.Unmarshal(event.Data, &fields) != nil {
			t.Fatal("invalid history event")
		}
		if _, present := fields["body_snippet"]; present != (i == 3) {
			t.Errorf("incorrect preview retention for event %d", i)
		}
	}
	if safeBodyPreview(p.SigningSensitive(), `{"v":"\u0078`+strings.Repeat("x", 232)+`"}`, false) {
		t.Error("accepted a preview beyond its decode budget")
	}
}
