package proxy

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestGD2414StreamCredentialDelivery(t *testing.T) {
	bus := telemetry.New()
	p := New(nil, fault.Config{}, bus)
	t.Cleanup(p.Close)
	_, live, cancel := bus.Subscribe()
	defer cancel()
	for _, stream := range []struct {
		kind     string
		metadata uint32
	}{{"ws_frame", previewMetadataWS | previewMetadataWSComplete}, {"sse_event", previewMetadataSSE}} {
		for _, tc := range []struct{ body, want string }{
			{`{"nested":{"client_secret":"` + "fixture" + `"}}`, ""},
			{`{"message":"ordinary"}`, `{"message":"ordinary"}`},
		} {
			p.publishWithMetadata(0, stream.kind, map[string]string{"preview": tc.body}, stream.metadata)
			select {
			case event := <-live:
				for _, e := range []telemetry.Event{event, bus.History(1)[0]} {
					var row struct {
						Preview string `json:"preview"`
					}
					if json.Unmarshal(e.Data, &row) != nil || row.Preview != tc.want {
						t.Errorf("%s: unexpected preview %q", stream.kind, row.Preview)
					}
				}
			default:
				t.Fatal("missing live event")
			}
		}
	}
}

func TestGD2414WebSocketCredentialBeforePublication(t *testing.T) {
	bus := telemetry.New()
	p := New(nil, fault.Config{}, bus)
	t.Cleanup(p.Close)
	bus.SetEventDataFilter(nil)
	for _, payload := range []string{`{"password":"` + "fixture" + `"}`, `{"message":"ordinary"}`} {
		pumpPreviewFrame(t, p, previewFrame(t, payload))
	}
	events := bus.History(0)
	if len(events) != 2 {
		t.Fatal("expected two frame events")
	}
	var private, public map[string]json.RawMessage
	if json.Unmarshal(events[0].Data, &private) != nil || json.Unmarshal(events[1].Data, &public) != nil ||
		private["preview"] != nil || public["preview"] == nil {
		t.Fatal("publication retained private data or lost the ordinary preview")
	}
}

func TestGD2414SSECredentialBeforeClippingOrCorruption(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		params     map[string]any
	}{
		{"clipped", `{"padding":"` + strings.Repeat("a", 130) + `","client_secret":"` + "fixture" + `"}`, map[string]any{"action": "stall", "stall_ms": 0}},
		{"corrupted", `{"client_secret":"` + "fixture" + `"}`, map[string]any{"action": "corrupt_json", "mode": "brace", "every": 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkSSECredentialPublication(t, tc.body, tc.params)
		})
	}
}

func checkSSECredentialPublication(t *testing.T, body string, params map[string]any) {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: "+body+"\n\n")
	}))
	defer up.Close()
	p, bus := newEncodedSSEProxy(t, up.URL, encodedSSEConfig(params))
	bus.SetEventDataFilter(nil)
	resp, err := http.Get("http://" + listenProxy(t, p) + "/")
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if err != nil || p.Wait(t.Context()) != nil {
		t.Fatal("SSE request did not finish")
	}
	for _, event := range bus.History(32) {
		if event.Type != "sse_event" {
			continue
		}
		var row struct {
			Kind    string `json:"kind"`
			Action  string `json:"action"`
			Preview string `json:"preview"`
		}
		if json.Unmarshal(event.Data, &row) != nil {
			t.Fatal("invalid event")
		}
		if row.Kind == "event" {
			if row.Preview != "" {
				t.Fatal("credential-bearing SSE preview retained")
			}
			if params["action"] == "corrupt_json" && row.Action != "corrupt_json" {
				t.Fatal("fixture did not corrupt the event")
			}
			return
		}
	}
	t.Fatal("missing SSE event")
}
