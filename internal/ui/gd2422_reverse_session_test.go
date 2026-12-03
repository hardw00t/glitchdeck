package ui

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
)

func TestGD2422ReverseSessionResponseRecording(t *testing.T) {
	secret := "opaque-" + "fixture-session"
	body := `"` + secret + `"`
	for _, tc := range []struct {
		name, method, path, upstreamPath string
		status                           int
		withhold                         bool
	}{
		{"session", "POST", "/session?keep=1", "/api/session", 200, true},
		{"encoded", "POST", "/%73ession", "/api/session", 200, true},
		{"other path", "POST", "/session/extra", "/api/session/extra", 200, false},
		{"other method", "GET", "/session", "/api/session", 200, false},
		{"failure", "POST", "/session", "/api/session", 401, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != tc.method || r.URL.Path != tc.upstreamPath || r.Header.Get("X-Ordinary") != "value" {
					t.Errorf("unexpected upstream request: %s %s", r.Method, r.URL.Path)
				}
				got, _ := io.ReadAll(r.Body)
				if string(got) != "request body" {
					t.Error("request body changed")
				}
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, body)
			}))
			defer up.Close()
			target, err := proxy.ParseExplicitTarget(up.URL + "/api")
			if err != nil {
				t.Fatal(err)
			}
			p := proxy.New(target, fault.Config{}, nil)
			defer p.Close()
			recording := NewRecorder()
			recording.Start(p)
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader("request body"))
			req.Host = "127.0.0.1"
			req.Header.Set("X-Ordinary", "value")
			res := httptest.NewRecorder()
			p.ServeHTTP(res, req)
			if res.Code != tc.status || res.Body.String() != body {
				t.Fatal("live response changed")
			}
			recording.Stop()
			doc, err := recording.Export("capture")
			if err != nil || len(doc.Cassettes) != 1 {
				t.Fatalf("missing cassette: %v", err)
			}
			want := body
			if tc.withhold {
				want = ""
			}
			if got := doc.Cassettes[0].Response.Body; got != want {
				t.Errorf("recorded response body = %q, want %q", got, want)
			}
		})
	}
}
