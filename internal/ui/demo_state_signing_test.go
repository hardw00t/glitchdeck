package ui

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDemoStateScreensStoredIDs(t *testing.T) {
	t.Setenv("STRIPE_WEBHOOK_SECRET", "")
	digest := strings.Repeat("a7", 32)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"orders":[{"order_id":%q,"amount_cents":100,"duplicate":false}],"charges":[{"order_id":%q,"amount_cents":100,"duplicate":false}]}`, digest, digest)
	}))
	defer upstream.Close()
	p, _, _ := signingReviewRecorder(t, "preserve", func(http.ResponseWriter, *http.Request) {})
	c := &control{Options: Options{DemoURL: upstream.URL}, p: p, client: upstream.Client()}
	request := httptest.NewRequest(http.MethodGet, "/api/demo/state", nil)
	before := httptest.NewRecorder()
	c.demoState(before, request)
	if before.Code != http.StatusOK || !strings.Contains(before.Body.String(), digest) {
		t.Fatal("empty registry altered demo state")
	}
	p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"t=1,v1=" + digest}})
	after := httptest.NewRecorder()
	c.demoState(after, request)
	if after.Code != http.StatusOK || strings.Contains(after.Body.String(), digest) || strings.Count(after.Body.String(), "REDACTED") != 2 {
		t.Fatal("demo state did not screen both stored IDs")
	}
}
