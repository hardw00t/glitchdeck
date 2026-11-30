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

func TestGD2414EncodedStreamCredentials(t *testing.T) {
	secret := `{"client_` + `secret":"fixture"}`
	encoded := base64.StdEncoding.EncodeToString([]byte(secret))
	for _, tc := range []struct {
		kind string
		meta uint32
	}{
		{"ws_frame", previewMetadataWS | previewMetadataWSComplete},
		{"sse_event", previewMetadataSSE},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			bus := telemetry.New()
			p := New(nil, fault.Config{}, bus)
			t.Cleanup(p.Close)
			fields := map[string]string{"preview": encoded}
			if tc.kind == "sse_event" {
				fields["event"], fields["id"] = encoded, encoded
				fields["terminal"] = encoded
			}
			p.publishWithMetadata(0, tc.kind, fields, tc.meta)
			var got map[string]any
			if json.Unmarshal(bus.History(1)[0].Data, &got) != nil {
				t.Fatal("invalid event")
			}
			for key := range fields {
				if _, ok := got[key]; ok {
					t.Errorf("encoded credential retained in %s", key)
				}
			}
		})
	}
}

func TestGD2414EncodedWebSocketCredentialBeforePublication(t *testing.T) {
	bus := telemetry.New()
	p := New(nil, fault.Config{}, bus)
	t.Cleanup(p.Close)
	bus.SetEventDataFilter(nil)
	payload := base64.StdEncoding.EncodeToString([]byte(`{"password":"` + "fixture" + `"}`))
	pumpPreviewFrame(t, p, previewFrame(t, payload))
	var got map[string]any
	if json.Unmarshal(bus.History(1)[0].Data, &got) != nil || got["preview"] != nil {
		t.Fatal("encoded credential retained before publication")
	}
}

func TestGD2414SSECredentialFieldsBeforePublication(t *testing.T) {
	secret := `{"password":"` + "fixture" + `"}`
	encoded := base64.StdEncoding.EncodeToString([]byte(secret))
	for _, value := range []string{secret, encoded} {
		t.Run(value, func(t *testing.T) {
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				_, _ = io.WriteString(w, "event: "+value+"\nid: "+value+"\ndata: "+value+"\n\n")
			}))
			defer up.Close()
			p, bus := newEncodedSSEProxy(t, up.URL, encodedSSEConfig(map[string]any{"action": "stall", "stall_ms": 0}))
			bus.SetEventDataFilter(nil)
			resp, err := http.Get("http://" + listenProxy(t, p) + "/")
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if p.Wait(t.Context()) != nil {
				t.Fatal("SSE request did not finish")
			}
			for _, event := range bus.History(32) {
				if event.Type != "sse_event" {
					continue
				}
				var got map[string]any
				if json.Unmarshal(event.Data, &got) != nil {
					t.Fatal("invalid event")
				}
				for _, key := range []string{"event", "id", "preview"} {
					if got[key] != nil && got[key] != "" {
						t.Errorf("credential retained in %s", key)
					}
				}
				return
			}
			t.Fatal("missing SSE event")
		})
	}
}

func TestGD2414StreamDecodedJSONUTF8(t *testing.T) {
	for _, tc := range []struct {
		name, preview string
		want          bool
	}{
		{"percent credential", `%7B%22password%22%3A%22` + "fixture" + `%22%7D`, false},
		{"ordinary JSON", `%7B%22message%22%3A%22ordinary%22%7D`, true},
		{"invalid UTF8", `%7B%22password%22%3A%22` + "fixture" + `%FF%22%7D`, true},
		{"invalid source UTF8", `{"password":"` + "fixture" + `","message":"` + "\xff" + `"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := safeStreamPreviewWithJSON(nil, tc.preview, true); got != tc.want {
				t.Errorf("safe preview = %v, want %v", got, tc.want)
			}
		})
	}
}
