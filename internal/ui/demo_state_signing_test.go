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

func TestDemoStateWithholdsSensitiveNumbers(t *testing.T) {
	number := strings.Repeat("1234567890", 6) + "1234"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `{"orders":[{"order_id":"safe","amount_cents":%s}],"nested":{"total":%s}}`, number, number)
	}))
	defer upstream.Close()
	p, _, _ := signingReviewRecorder(t, "preserve", func(http.ResponseWriter, *http.Request) {})
	p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + number}})
	c := &control{Options: Options{DemoURL: upstream.URL}, p: p, client: upstream.Client()}
	response := httptest.NewRecorder()
	c.demoState(response, httptest.NewRequest(http.MethodGet, "/", nil))
	if response.Code != http.StatusBadGateway || strings.Contains(response.Body.String(), number) {
		t.Fatal("sensitive numeric snapshot was not withheld")
	}
}

func TestDemoStateWithholdsWhenRegistryChangesDuringFetch(t *testing.T) {
	number := strings.Repeat("1234567890", 6) + "1234"
	p, _, _ := signingReviewRecorder(t, "preserve", func(http.ResponseWriter, *http.Request) {})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + number}})
		fmt.Fprint(w, `{"total":42}`)
	}))
	defer upstream.Close()
	c := &control{Options: Options{DemoURL: upstream.URL}, p: p, client: upstream.Client()}
	response := httptest.NewRecorder()
	c.demoState(response, httptest.NewRequest(http.MethodGet, "/", nil))
	if response.Code != http.StatusBadGateway || strings.Contains(response.Body.String(), number) {
		t.Fatal("snapshot survived a registry change")
	}
}

type demoLockWriter struct {
	http.ResponseWriter
	c      *control
	locked bool
}

func (w *demoLockWriter) WriteHeader(status int) {
	if !w.c.cfgMu.TryLock() {
		w.locked = true
	} else {
		w.c.cfgMu.Unlock()
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *demoLockWriter) Write(data []byte) (int, error) {
	if !w.c.cfgMu.TryLock() {
		w.locked = true
	} else {
		w.c.cfgMu.Unlock()
	}
	return w.ResponseWriter.Write(data)
}

func TestDemoStateReleasesConfigLockBeforeWrites(t *testing.T) {
	p, _, _ := signingReviewRecorder(t, "preserve", func(http.ResponseWriter, *http.Request) {})
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"orders":[]}`)
	}))
	defer upstream.Close()
	c := &control{Options: Options{DemoURL: upstream.URL}, p: p, client: upstream.Client()}
	for _, blocked := range []bool{false, true} {
		c.demoStateBlocked = blocked
		w := &demoLockWriter{ResponseWriter: httptest.NewRecorder(), c: c}
		c.demoState(w, httptest.NewRequest(http.MethodGet, "/", nil))
		if w.locked {
			t.Fatal("demo state wrote while holding config lock")
		}
	}
}
