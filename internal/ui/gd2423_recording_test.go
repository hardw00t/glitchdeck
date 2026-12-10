package ui

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestGD2423RecordingCredentialSurfaces(t *testing.T) {
	secret := strings.Join([]string{"opaque", "fixture"}, "-")
	body := `{"value":"` + secret + `"}`
	type request struct{ path, header string }
	wire := make(chan request, 1)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		wire <- request{req.URL.RequestURI(), req.Header.Get("X-Storage-Pass")}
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
	const legacy = "/rest/com/vmware/cis/session"
	botPath := strings.Join([]string{"/bot", "123456789:", "opaque_fixture/sendMessage"}, "")
	for _, tc := range []struct {
		method, path, wantPath, wantBody string
		status                           int
	}{
		{"POST", legacy + "?keep=1", legacy + "?keep=1", "", http.StatusOK},
		{"POST", "/api/session", "/api/session", "", http.StatusOK},
		{"GET", legacy, legacy, body, http.StatusOK},
		{"POST", legacy + "/extra", legacy + "/extra", body, http.StatusOK},
		{"POST", legacy + "?fail=1", legacy + "?fail=1", body, http.StatusUnauthorized},
		{"POST", botPath, "/botREDACTED/sendMessage", body, http.StatusOK},
	} {
		t.Run(tc.method+" "+tc.wantPath, func(t *testing.T) {
			bus := telemetry.New()
			p := proxy.New(target, fault.Config{}, bus)
			defer p.Close()
			recording := NewRecorder()
			recording.Start(p)
			req := httptest.NewRequest(tc.method, tc.path, nil)
			req.Host = "127.0.0.1"
			req.Header.Set("X-Storage-Pass", secret)
			req.Header.Set("X-Other", "ordinary")
			res := httptest.NewRecorder()
			p.ServeHTTP(res, req)
			if res.Code != tc.status || res.Body.String() != body {
				t.Fatal("forwarded response changed")
			}
			recording.Stop()
			select {
			case got := <-wire:
				if got != (request{tc.path, secret}) {
					t.Fatal("forwarded request changed")
				}
			default:
				t.Fatal("upstream did not receive request")
			}
			var event struct{ Path string }
			history := bus.History(0)
			if len(history) != 1 || json.Unmarshal(history[0].Data, &event) != nil || event.Path != tc.wantPath {
				t.Error("HTTP history did not preserve the ordinary path and omit credentials")
			}
			doc, err := recording.Export("capture")
			if err != nil || len(doc.Cassettes) != 1 || len(doc.Script) != 1 {
				t.Fatalf("missing recorded exchange: %v", err)
			}
			if got := doc.Cassettes[0].Response; got.Status != tc.status || got.Body != tc.wantBody {
				t.Error("unexpected cassette response")
			}
			if got := doc.Script[0].HTTP; got.Path != tc.wantPath || got.Headers["X-Storage-Pass"] != "" || got.Headers["X-Other"] != "ordinary" {
				t.Error("recorded request did not preserve the ordinary path/header and omit credentials")
			}
		})
	}
}
