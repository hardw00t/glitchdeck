package proxy

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestGD249UnsignedRequestTelemetry(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
	}))
	defer up.Close()
	target, _ := url.Parse(up.URL)
	bus := telemetry.New()
	p := New(target, fault.Config{}, bus)
	defer p.Close()
	server := httptest.NewServer(p)
	defer server.Close()

	credential := "npm_" + strings.Repeat("z", 36)
	for i, tc := range []struct{ uri, body, path, preview string }{
		{"/hook?access_token=fake-token&keep=yes", "ordinary", "/hook?access_token=REDACTED&keep=yes", "ordinary"},
		{"/hook?value=%6e" + credential[1:], credential, "[redacted]", ""},
		{"/hook", strings.Repeat(".", 240) + credential, "/hook", ""},
	} {
		bus.Clear()
		resp, err := server.Client().Post(server.URL+tc.uri, "text/plain", strings.NewReader(tc.body))
		if err != nil {
			t.Fatal("posting request failed")
		}
		resp.Body.Close()
		if err := p.Wait(t.Context()); err != nil {
			t.Fatal("waiting for proxy failed")
		}
		events := bus.History(0)
		var fields struct {
			Path    string `json:"path"`
			Preview string `json:"body_snippet"`
		}
		if len(events) != 1 || json.Unmarshal(events[0].Data, &fields) != nil || fields.Path != tc.path || fields.Preview != tc.preview {
			t.Errorf("incorrect unsigned telemetry in case %d", i)
		}
	}
}

func TestGD249DecodedPreviewJSONStrings(t *testing.T) {
	bus := telemetry.New()
	p := New(nil, fault.Config{}, bus)
	defer p.Close()
	digest := strings.Repeat("a", 64)
	p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v" + "1=" + digest}})
	for i, body := range []string{` {"\u0061` + digest[1:] + `":"ordinary"}`, ` {"\u0062":"ordinary"}`} {
		encoded := base64.StdEncoding.EncodeToString([]byte(body))
		p.publishPreview(0, map[string]any{"body_snippet": encoded}, true, false, 0)
		events := bus.History(1)
		var fields map[string]json.RawMessage
		if len(events) != 1 || json.Unmarshal(events[0].Data, &fields) != nil || (fields["body_snippet"] != nil) != (i == 1) {
			t.Errorf("incorrect decoded JSON preview retention in case %d", i)
		}
	}
}
