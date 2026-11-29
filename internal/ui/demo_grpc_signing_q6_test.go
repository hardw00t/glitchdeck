package ui

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/demo"
)

// Q6: percent-encoded gRPC messages must be screened after decoding.
func TestDemoGRPCScreensDecodedMessage(t *testing.T) {
	digest := strings.Repeat("a7", 32)
	message := "failure " + digest
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Grpc-Status", "13")
		w.Header().Set("Grpc-Message", url.PathEscape("failure ")+"%61"+digest[1:])
	}))
	upstream.Config.Protocols = demo.Protocols()
	upstream.Start()
	defer upstream.Close()
	p, _, _ := signingReviewRecorder(t, "preserve", func(http.ResponseWriter, *http.Request) {})
	c := &control{Options: Options{Listen: upstream.Listener.Addr().String(), DemoURL: upstream.URL}, p: p}
	call := func() *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		c.demoGRPC(w, httptest.NewRequest(http.MethodPost, "/api/demo/grpc", nil))
		return w
	}
	if w := call(); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), message) {
		t.Fatal("unsigned message changed")
	}
	p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + digest}})
	if w := call(); w.Code != http.StatusOK || strings.Contains(w.Body.String(), digest) || !strings.Contains(w.Body.String(), "REDACTED") {
		t.Fatal("decoded message was not screened")
	}
}
