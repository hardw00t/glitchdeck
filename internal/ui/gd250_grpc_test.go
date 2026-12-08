package ui

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
)

type gd250PartialWriter struct {
	header http.Header
	writes int
}

func (w *gd250PartialWriter) Header() http.Header { return w.header }
func (w *gd250PartialWriter) WriteHeader(int)     { w.writes++ }
func (w *gd250PartialWriter) Write(p []byte) (int, error) {
	w.writes++
	return 1, errors.New("write failed")
}

func TestGD250GRPCPublicationFence(t *testing.T) {
	p := proxy.New(nil, fault.Config{}, nil)
	defer p.Close()
	c := control{p: p}
	registry := p.SigningSensitive()
	_, revision := registry.State()
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		t.Fatal(err)
	}
	marker := hex.EncodeToString(raw)
	result := map[string]any{"grpc_message": marker, "h2_error": marker, "grpc_status": nil, "http_status": 200}
	c.screenDemoGRPCResult(result, registry, revision)
	registry.ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + marker}})
	w := httptest.NewRecorder()
	c.respondDemoGRPC(w, result, registry, revision)
	if w.Code != http.StatusConflict || strings.Contains(w.Body.String(), marker) {
		t.Fatalf("stale response: %d %q", w.Code, w.Body.String())
	}
	_, revision = registry.State()
	result["grpc_message"], result["h2_error"] = "ordinary", ""
	c.screenDemoGRPCResult(result, registry, revision)
	w = httptest.NewRecorder()
	c.respondDemoGRPC(w, result, registry, revision)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "ordinary") {
		t.Fatalf("stable response: %d %q", w.Code, w.Body.String())
	}
	partial := &gd250PartialWriter{header: make(http.Header)}
	c.respondDemoGRPC(partial, result, registry, revision)
	if partial.writes != 1 {
		t.Fatalf("response attempted %d writes after failure", partial.writes)
	}
}
