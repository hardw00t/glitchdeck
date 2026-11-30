package proxy

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestGD2416FormAndPollingPreviewFollowup(t *testing.T) {
	secret := "opaque-" + "fixture"
	payload := `{"password":"` + secret + `"}`
	packet := "40" + payload
	namespace := "40/ns?token=" + secret + ","
	escapedLF := `4:4a\nb` + strconv.Itoa(len(namespace)) + ":" + namespace
	form := "application/x-www-form-urlencoded"
	jsonp := "/socket.io/?j=0"
	polling := "/socket.io/?EIO=3&transport=polling"
	for _, tc := range []struct {
		name, path, media, body string
		blocked                 bool
	}{
		{"literal declared form", "/upload", form, "payload=" + payload, true},
		{"literal untyped form", "/upload", "", "payload=" + payload, true},
		{"ordinary literal form", "/upload", form, `payload={"output_tokens":3}`, false},
		{"JSONP length-framed form", jsonp, form, "d=" + url.QueryEscape(strconv.Itoa(len(packet))+":"+packet), true},
		{"untyped polling form", polling, "", "d=" + url.QueryEscape(packet), true},
		{"JSONP namespace", jsonp, form, "d=" + url.QueryEscape("40/ns?token="+secret+","), true},
		{"JSONP restores newline before framing", jsonp, form, "d=" + url.QueryEscape(escapedLF), true},
		{"plain JSONP decoded pattern", jsonp, "text/plain", "d=42%5B%22note%22%2C%22" + ("gh" + "p%5Ffixture") + "%22%5D", true},
		{"JSONP form as custom text", jsonp, "text/custom", "d=" + url.QueryEscape(packet), true},
		{"unrelated d field", "/upload", form, "d=" + url.QueryEscape("40/ns?token="+secret+","), false},
		{"custom polling credential", polling, "text/custom", "2\x1e" + packet, true},
		{"non-packet polling text", polling, "text/event-stream", "data: " + payload, true},
		{"ordinary custom polling", polling, "text/custom", `40/ns,{"message":"ordinary"}`, false},
		{"unrelated custom text", "/upload", "text/custom", "ordinary", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
			}))
			defer upstream.Close()
			target, err := url.Parse(upstream.URL)
			if err != nil {
				t.Fatal(err)
			}
			bus := telemetry.New()
			p := New(target, fault.Config{}, bus)
			defer p.Close()
			server := httptest.NewServer(p)
			defer server.Close()
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+tc.path, strings.NewReader(tc.body))
			if err != nil {
				t.Fatal(err)
			}
			if tc.media != "" {
				req.Header.Set("Content-Type", tc.media)
			}
			resp, err := server.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("POST status %d", resp.StatusCode)
			}
			if err := p.Wait(t.Context()); err != nil {
				t.Fatal(err)
			}
			events := bus.History(0)
			var fields struct {
				Snippet string `json:"body_snippet"`
			}
			if len(events) != 1 || json.Unmarshal(events[0].Data, &fields) != nil {
				t.Fatal("missing HTTP event")
			}
			if tc.blocked && fields.Snippet != "" || !tc.blocked && fields.Snippet != tc.body {
				t.Errorf("unexpected retained body: %q", fields.Snippet)
			}
		})
	}
}
