package proxy

import (
	"encoding/base64"
	"encoding/binary"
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
		{"shifted quotes", `2026-01-01 "prefix "\u0066` + key[1:] + `" tail"`, ""},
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
	bus.Publish("http_req", map[string]string{"path": "/?CLIENT_SECRET=" + "fake-query" + "#" + "fake-suffix" + "&keep=yes"})
	var got struct{ Path string }
	if json.Unmarshal(bus.History(1)[0].Data, &got) != nil || got.Path != "/?CLIENT_SECRET=REDACTED&keep=yes" {
		t.Error("history retained a suffix after a raw hash in a query value")
	}
}

func TestGD2410GRPCHistoryScreensJoinedPath(t *testing.T) {
	bus := telemetry.New()
	p := New(nil, fault.Config{}, bus)
	t.Cleanup(p.Close)
	service, method := "fixture.Service", "FixtureCall"
	r := httptest.NewRequest(http.MethodPost, "/"+service+"/"+method, nil)
	p.grpcEvent(0, 1, r, http.StatusOK, nil, "proxy", "", "", "", "", "", false, 0, 0, time.Now(), 0)
	check := func(wantService, wantMethod string) {
		t.Helper()
		var got struct{ Service, Method string }
		if json.Unmarshal(bus.History(1)[0].Data, &got) != nil || got.Service != wantService || got.Method != wantMethod {
			t.Error("incorrect retained gRPC path labels")
		}
	}
	check(service, method)
	t.Setenv("GD2410_GRPC_KEY", service+"/"+method)
	(signing.Config{SecretEnv: "GD2410_GRPC_KEY"}).ObserveSecret(p.SigningSensitive())
	check("", "")
}

func TestGD2410SSELabelScreening(t *testing.T) {
	bus := telemetry.New()
	p := New(nil, fault.Config{}, bus)
	t.Cleanup(p.Close)
	_, live, cancel := bus.Subscribe()
	defer cancel()
	token := "gh" + "p_" + strings.Repeat("Z", 36)
	for _, tc := range []struct {
		label, want string
		clipped     bool
	}{
		{token, "", false},
		{strings.Repeat("z", 256), "", true},
		{"ordinary", "ordinary", false},
	} {
		metadata := previewMetadataSSE
		if tc.clipped {
			metadata |= previewMetadataSSEEventClipped | previewMetadataSSEIDClipped
		}
		p.publishWithMetadata(0, "sse_event", map[string]string{"event": tc.label, "id": tc.label, "preview": "ordinary"}, metadata)
		select {
		case event := <-live:
			for _, source := range []telemetry.Event{event, bus.History(1)[0]} {
				var got struct{ Event, ID, Preview string }
				if json.Unmarshal(source.Data, &got) != nil || got.Event != tc.want || got.ID != tc.want || got.Preview != "ordinary" {
					t.Error("incorrect SSE labels in live or retained event")
				}
			}
		default:
			t.Fatal("missing SSE event")
		}
	}
}

func TestGD2410SSEPercentEncodedPreview(t *testing.T) {
	bus := telemetry.New()
	p := New(nil, fault.Config{}, bus)
	t.Cleanup(p.Close)
	token := "%67h" + "p_" + strings.Repeat("Z", 36)
	p.publishWithMetadata(0, "sse_event", map[string]string{"preview": token}, previewMetadataSSE)
	if strings.Contains(string(bus.History(1)[0].Data), token) {
		t.Fatal("SSE preview retained a URL-escaped credential")
	}
}

func TestGD2410StreamUTF16Preview(t *testing.T) {
	bus := telemetry.New()
	p := New(nil, fault.Config{}, bus)
	t.Cleanup(p.Close)
	token := "gh" + "p_" + strings.Repeat("Z", 12)
	for _, order := range []binary.AppendByteOrder{binary.LittleEndian, binary.BigEndian} {
		wide := order.AppendUint16(nil, 0xfeff)
		for _, ch := range token {
			wide = order.AppendUint16(wide, uint16(ch))
		}
		preview := base64.StdEncoding.EncodeToString(wide)
		for _, tc := range []struct {
			kind     string
			metadata uint32
		}{{"sse_event", previewMetadataSSE}, {"ws_frame", previewMetadataWS | previewMetadataWSComplete}} {
			p.publishWithMetadata(0, tc.kind, map[string]string{"preview": preview}, tc.metadata)
			if strings.Contains(string(bus.History(1)[0].Data), preview) {
				t.Errorf("%s retained a UTF-16 credential preview", tc.kind)
			}
		}
	}
}
