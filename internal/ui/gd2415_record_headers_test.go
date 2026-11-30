package ui

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
)

func TestGD2415CaptureOmitsForwardedCustomerKeys(t *testing.T) {
	keys := []string{"X-Goog-Encryption-Key", "X-Goog-Copy-Source-Encryption-Key", "X-Ms-Encryption-Key"}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, key := range keys {
			if r.Header.Get(key) != "opaque" {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer up.Close()
	target, err := proxy.ParseExplicitTarget(up.URL)
	if err != nil {
		t.Fatal(err)
	}
	p := proxy.New(target, fault.Config{}, nil)
	defer p.Close()
	recording := NewRecorder()
	recording.Start(p)
	req := httptest.NewRequest(http.MethodPut, "/object?private_token=opaque&keep=one", nil)
	req.Host = "127.0.0.1"
	for _, key := range keys {
		req.Header.Set(key, "opaque")
	}
	req.Header.Set("X-Other", "ordinary")
	response := httptest.NewRecorder()
	p.ServeHTTP(response, req)
	if response.Code != http.StatusNoContent {
		t.Fatalf("upstream did not receive unmodified encryption headers: status %d", response.Code)
	}
	doc, err := recording.Export("capture")
	if err != nil || len(doc.Script) != 1 || doc.Script[0].HTTP == nil {
		t.Fatalf("missing recorded request: %v", err)
	}
	got := doc.Script[0].HTTP
	if len(got.Headers) != 1 || got.Headers["X-Other"] != "ordinary" || got.Path != "/object?private_token=REDACTED&keep=one" {
		t.Fatal("recording did not omit encryption headers and redact the query while retaining ordinary data")
	}
}
