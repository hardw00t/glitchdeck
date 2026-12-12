package ui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestGD2418StoppedExportScreensLiveRegistry(t *testing.T) {
	digest := strings.Repeat("a7", 32)
	for _, tc := range []struct {
		name, body string
		status     int
	}{
		{"late signing material", digest, http.StatusBadRequest},
		{"ordinary body", "ordinary response body", http.StatusOK},
	} {
		t.Run(tc.name, func(t *testing.T) {
			target, _ := proxy.ParseTarget("http://127.0.0.1:3000")
			bus := telemetry.New()
			p := proxy.New(target, fault.Config{Seed: 1}, bus)
			defer p.Close()
			recording := NewRecorder()
			recording.Start(p)
			recording.rec.shouldCaptureResponse(1)
			recording.rec.request(proxy.Record{Seq: 1, At: time.Now(), Method: "GET", Path: "/"})
			recording.rec.response(proxy.ResponseRecord{Seq: 1, Status: http.StatusOK, Body: []byte(tc.body)})
			recording.Stop()
			p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + digest}})

			h := New(p, bus, Options{Target: target.String(), Recording: recording})
			req := httptest.NewRequest(http.MethodGet, "/api/tape/export", nil)
			req.Host, req.RemoteAddr = "localhost", "127.0.0.1:12345"
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != tc.status || strings.Contains(w.Body.String(), digest) || tc.status == http.StatusOK && !strings.Contains(w.Body.String(), tc.body) {
				t.Fatalf("export: status=%d body=%q", w.Code, w.Body.String())
			}
		})
	}
}
