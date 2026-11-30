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
)

func TestGD2417RR8UnsupportedSSEEncodingReasons(t *testing.T) {
	secret := "sk_" + "live_" + strings.Repeat("a", 32)
	encoded := base64.StdEncoding.EncodeToString([]byte(secret))
	for _, tc := range []struct{ name, encoding, raw, want string }{
		{"credential", secret, secret, "encoding_unsupported"},
		{"decoded credential", encoded, encoded, "encoding_unsupported"},
		{"raw credential", strings.ToLower(encoded), encoded, "encoding_unsupported"},
		{"normalized credential", encoded, "ordinary", "encoding_unsupported"},
		{"ordinary", "br", "BR", "encoding_unsupported:br"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := New(nil, fault.Config{}, nil)
			defer p.Close()
			p.SetOptions(Options{SuppressStderr: true})
			rule := &fault.Rule{ID: "stream"}
			if got := p.skipUnsupportedSSE(0, rule, tc.encoding, tc.raw); got != tc.want {
				t.Errorf("reason = %q, want %q", got, tc.want)
			}
			if got := p.Stats()[rule.ID].SkipReasons; len(got) != 1 || got[tc.want] != 1 {
				t.Errorf("skip counters = %v", got)
			}
		})
	}
}

func TestGD2417RR8UnsupportedSSERequestReason(t *testing.T) {
	secret := "sk_" + "live_" + strings.Repeat("a", 32)
	encoded := base64.StdEncoding.EncodeToString([]byte(secret))
	for _, tc := range []struct{ name, encoding, wantReason, wantEncoding string }{
		{"decoded credential", encoded, "encoding_unsupported", "encoding_unsupported"},
		{"ordinary", "BR", "encoding_unsupported:br", "br"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				w.Header().Set("Content-Encoding", tc.encoding)
				_, _ = io.WriteString(w, "data: hello\n\n")
			}))
			defer up.Close()
			p, bus := newEncodedSSEProxy(t, up.URL, encodedSSEConfig(map[string]any{"action": "truncate"}))
			p.SetOptions(Options{SuppressStderr: true})
			resp, err := http.Get("http://" + listenProxy(t, p))
			if err != nil {
				t.Fatal(err)
			}
			_, err = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if err != nil {
				t.Fatal(err)
			}
			if got := resp.Header.Get("Content-Encoding"); got != tc.encoding {
				t.Errorf("forwarded encoding = %q, want %q", got, tc.encoding)
			}
			end := encodedSSEEnd(t, p, bus)
			if end["encoding"] != tc.wantEncoding {
				t.Errorf("stream end encoding = %v, want %s", end["encoding"], tc.wantEncoding)
			}
			found := false
			for _, event := range bus.History(32) {
				if event.Type != "http_req" {
					continue
				}
				var row map[string]any
				if err := json.Unmarshal(event.Data, &row); err != nil {
					t.Fatal(err)
				}
				found = true
				if row["fault_skipped"] != tc.wantReason {
					t.Errorf("fault_skipped = %v, want %s", row["fault_skipped"], tc.wantReason)
				}
			}
			if !found {
				t.Error("missing request event")
			}
			if got := p.Stats()["stream"].SkipReasons; got[tc.wantReason] != 1 {
				t.Errorf("skip counters = %v", got)
			}
		})
	}
}
