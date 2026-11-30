package proxy

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestGD2410EmbeddedJSONBodyPreview(t *testing.T) {
	bus := telemetry.New()
	p := New(nil, fault.Config{}, bus)
	t.Cleanup(p.Close)
	key := "f:" + strings.Repeat("fixture.", 3)
	t.Setenv("GD2410_PREVIEW_KEY", key)
	(signing.Config{SecretEnv: "GD2410_PREVIEW_KEY"}).ObserveSecret(p.SigningSensitive())

	for _, tc := range []struct{ name, body, want string }{
		{"registered key", `2026-01-01 "\u0066` + key[1:] + `"`, ""},
		{"ordinary text", `2026-01-01 "\u006f: ok"`, `2026-01-01 "\u006f: ok"`},
		{"incomplete escape", `2026-01-01 "\u006`, ""},
	} {
		p.publishPreview(0, map[string]any{"body_snippet": tc.body}, true, false, previewMetadataPlainText)
		var got struct {
			Snippet string `json:"body_snippet"`
		}
		if err := json.Unmarshal(bus.History(1)[0].Data, &got); err != nil || got.Snippet != tc.want {
			t.Errorf("%s: incorrect embedded JSON body preview (present=%t)", tc.name, got.Snippet != "")
		}
	}
}

func TestGD2410UnsignedStreamPreviews(t *testing.T) {
	bus := telemetry.New()
	p := New(nil, fault.Config{}, bus)
	t.Cleanup(p.Close)
	_, live, cancel := bus.Subscribe()
	defer cancel()
	token := "gh" + "p_" + strings.Repeat("Z", 36)
	for _, kind := range []string{"sse_event", "ws_frame"} {
		for _, tc := range []struct{ text, want string }{{token, ""}, {"ordinary", "ordinary"}} {
			metadata := previewMetadataSSE
			if kind == "ws_frame" {
				metadata = previewMetadataWS | previewMetadataWSComplete
			}
			p.publishWithMetadata(0, kind, map[string]string{"preview": tc.text}, metadata)
			select {
			case event := <-live:
				for _, source := range []telemetry.Event{event, bus.History(1)[0]} {
					var got struct{ Preview string }
					if json.Unmarshal(source.Data, &got) != nil || source.Type != kind || got.Preview != tc.want {
						t.Errorf("incorrect %s preview", kind)
					}
				}
			default:
				t.Fatal("missing live event")
			}
		}
	}
}

func TestGD2410GRPCHistoryScreensLateDigest(t *testing.T) {
	bus := telemetry.New()
	p := New(nil, fault.Config{}, bus)
	t.Cleanup(p.Close)
	digest := strings.Repeat("ab", 32)
	encoded := base64.RawURLEncoding.EncodeToString([]byte(digest))
	request := httptest.NewRequest(http.MethodPost, "/"+encoded+"/"+encoded, nil)
	p.grpcEvent(0, 1, request, http.StatusOK, nil, "proxy", "", "", "", "", "", false, 0, 0, time.Now(), 0)
	assertFields := func(want string) {
		t.Helper()
		var got struct{ Service, Method string }
		if json.Unmarshal(bus.History(1)[0].Data, &got) != nil || got.Service != want || got.Method != want {
			t.Error("incorrect retained gRPC labels")
		}
	}
	assertFields(encoded)
	p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v" + "1=" + digest}})
	assertFields("")
}

func TestGD2410HistoryRedactsClientSecret(t *testing.T) {
	bus := telemetry.New()
	p := New(nil, fault.Config{}, bus)
	t.Cleanup(p.Close)
	bus.Publish("http_req", map[string]string{"path": "/?CLIENT_SECRET=" + "fake-query" + "&keep=yes#route?%63lient_secret=" + "fake-fragment"})
	var got struct{ Path string }
	if json.Unmarshal(bus.History(1)[0].Data, &got) != nil || got.Path != "/?CLIENT_SECRET=REDACTED&keep=yes#route?%63lient_secret=REDACTED" {
		t.Error("history did not redact both client secret values")
	}
}
