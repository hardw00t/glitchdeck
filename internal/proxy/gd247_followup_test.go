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

func TestGD247_S1_WebSocketHistoryScreensBase64(t *testing.T) {
	const env = "GD247_FAKE_WS_KEY"
	key := strings.Repeat("fake-ws-?", 3)
	t.Setenv(env, key)
	bus := telemetry.New()
	p := New(nil, fault.Config{}, bus)
	defer p.Close()
	p.publishWithMetadata(0, "ws_frame", map[string]any{"preview": base64.RawURLEncoding.EncodeToString([]byte(key))}, previewMetadataWS|previewMetadataWSComplete)
	(signing.Config{SecretEnv: env}).ObserveSecret(p.SigningSensitive())
	p.publishWithMetadata(0, "ws_frame", map[string]any{"preview": url.PathEscape(base64.StdEncoding.EncodeToString([]byte(key + "!")))}, previewMetadataWS|previewMetadataWSComplete)
	p.publishWithMetadata(0, "ws_frame", map[string]any{"preview": "ordinary"}, previewMetadataWS|previewMetadataWSComplete)
	events := bus.History(0)
	if len(events) != 3 {
		t.Fatal("history lost WebSocket events")
	}
	for i, event := range events {
		var fields map[string]json.RawMessage
		if json.Unmarshal(event.Data, &fields) != nil {
			t.Fatal("invalid history event")
		}
		if _, present := fields["preview"]; present != (i == 2) {
			t.Errorf("incorrect WebSocket preview retention for event %d", i)
		}
	}
}

func TestGD247_S13_UnchangedFormPreviewKeepsBudget(t *testing.T) {
	var sensitive signing.Sensitive
	if !safeBodyPreview(&sensitive, "field="+strings.Repeat("z", 230), true) {
		t.Fatal("ordinary form field exceeded the preview budget")
	}
}
