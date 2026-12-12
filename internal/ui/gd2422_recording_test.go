package ui

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
)

func TestGD2422RecordedSessionAndHeaders(t *testing.T) {
	secret := strings.Join([]string{"opaque", "fixture"}, "-")
	body := `"` + secret + `"`
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Header.Get("X-Hasura-Access-Key") != secret || req.Header.Get("Cf-Access-Jwt-Assertion") != secret {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if req.URL.Query().Has("fail") {
			w.WriteHeader(http.StatusUnauthorized)
		}
		fmt.Fprint(w, body)
	}))
	defer up.Close()
	target, err := proxy.ParseExplicitTarget(up.URL)
	if err != nil {
		t.Fatal(err)
	}
	p := proxy.New(target, fault.Config{}, nil)
	defer p.Close()
	for _, tc := range []struct {
		method, path, wantBody string
		status                 int
	}{
		{"POST", "/api/session?keep=1", "", http.StatusOK},
		{"GET", "/api/session", body, http.StatusOK},
		{"POST", "/api/session/extra", body, http.StatusOK},
		{"POST", "/api/session?fail=1", body, http.StatusUnauthorized},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.Host = "127.0.0.1"
		recording := NewRecorder()
		recording.Start(p)
		req.Header.Set("X-Hasura-Access-Key", secret)
		req.Header.Set("Cf-Access-Jwt-Assertion", secret)
		req.Header.Set("X-Other", "ordinary")
		res := httptest.NewRecorder()
		p.ServeHTTP(res, req)
		if res.Code != tc.status || res.Body.String() != body {
			t.Fatalf("live exchange changed for %s %s: status %d", tc.method, tc.path, res.Code)
		}
		recording.Stop()
		doc, err := recording.Export("capture")
		if err != nil || len(doc.Cassettes) == 0 || len(doc.Script) == 0 {
			t.Fatalf("missing recorded exchange: %v", err)
		}
		got := doc.Cassettes[len(doc.Cassettes)-1].Response
		if got.Status != tc.status || got.Body != tc.wantBody {
			t.Errorf("unexpected cassette response for %s %s", tc.method, tc.path)
		}
		headers := doc.Script[len(doc.Script)-1].HTTP.Headers
		if len(headers) != 1 || headers["X-Other"] != "ordinary" {
			t.Error("recorded headers did not omit origin credentials and preserve the ordinary header")
		}
	}
}
