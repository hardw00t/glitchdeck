package ui

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestGD2413RecordedHeaders(t *testing.T) {
	secret := "capture" + "-credential"
	keys := []string{"X-Amz-Server-Side-Encryption-Customer-Key", "X-Amz-Server-Side-Encryption-Customer-Key-Md5", "X-Amz-Copy-Source-Server-Side-Encryption-Customer-Key", "X-Amz-Copy-Source-Server-Side-Encryption-Customer-Key-Md5", "X-Auth-Key", "Dd-Application-Key"}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, key := range keys {
			if r.Header.Get(key) != secret {
				t.Errorf("upstream %s = %q", key, r.Header.Get(key))
			}
			w.Header().Set(key, secret)
		}
		w.Header().Set("Link", "<http://127.0.0.1/?token="+secret+">; rel=next")
		w.Header().Set("Refresh", "0; url=http://127.0.0.1/?token="+secret)
		w.Header().Set("Location", "http://127.0.0.1/path?token="+secret)
		w.Header().Set("X-Safe", "kept")
	}))
	defer upstream.Close()
	target, err := proxy.ParseExplicitTarget(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	p := proxy.New(target, fault.Config{}, nil)
	defer p.Close()
	p.SetOptions(proxy.Options{AllowLoopbackEgress: true})
	recording := NewRecorder()
	recording.Start(p)
	req := httptest.NewRequest(http.MethodGet, upstream.URL+"/", nil)
	for _, key := range keys {
		req.Header.Set(key, secret)
	}
	req.Header.Set("Link", "request-link")
	req.Header.Set("Refresh", "request-refresh")
	w := httptest.NewRecorder()
	p.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	if w.Header().Get("Link") == "" || w.Header().Get("Refresh") == "" {
		t.Fatal("live response headers changed")
	}
	recording.Stop()
	doc, err := recording.Export("capture")
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Script) != 1 || doc.Script[0].HTTP == nil || len(doc.Cassettes) != 1 {
		t.Fatalf("recorded document: %+v", doc)
	}
	requestHeaders := doc.Script[0].HTTP.Headers
	responseHeaders := doc.Cassettes[0].Response.Headers
	for _, key := range keys {
		for _, headers := range []map[string]string{requestHeaders, responseHeaders} {
			for name := range headers {
				if strings.EqualFold(name, key) {
					t.Errorf("recorded sensitive header %s", name)
				}
			}
		}
	}
	for _, key := range []string{"Link", "Refresh"} {
		if requestHeaders[key] == "" {
			t.Errorf("request %s missing", key)
		}
		for name := range responseHeaders {
			if strings.EqualFold(name, key) {
				t.Errorf("recorded response header %s", name)
			}
		}
	}
	if responseHeaders["X-Safe"] != "kept" {
		t.Errorf("safe header = %q", responseHeaders["X-Safe"])
	}
	if location := responseHeaders["Location"]; location == "" || strings.Contains(location, secret) {
		t.Errorf("location = %q", location)
	}
}

func TestGD2413FaultStateEventScreensEncodedID(t *testing.T) {
	bus := telemetry.New()
	p := proxy.New(nil, fault.Config{}, bus)
	defer p.Close()
	_, events, unsubscribe := bus.Subscribe()
	defer unsubscribe()
	secret := "gh" + "p_" + strings.Repeat("X", 36)
	encoded := base64.RawURLEncoding.EncodeToString([]byte(secret))
	request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/faults", strings.NewReader(`{"id":"`+encoded+`","enabled":true,"fault":{"type":"tcp-rst"}}`))
	request.RemoteAddr = "127.0.0.1:12345"
	w := httptest.NewRecorder()
	New(p, bus, Options{}).ServeHTTP(w, request)
	if w.Code != http.StatusCreated || strings.Contains(w.Body.String(), encoded) {
		t.Fatalf("unexpected fault update: %d %s", w.Code, w.Body.String())
	}
	select {
	case event := <-events:
		if event.Type != "fault_state" || strings.Contains(string(event.Data), encoded) {
			t.Fatal("public fault state event contained the encoded ID")
		}
	default:
		t.Fatal("fault update did not publish state")
	}
}

func TestGD2413FaultStateEventRescreensNewlyObservedSecret(t *testing.T) {
	bus := telemetry.New()
	p := proxy.New(nil, fault.Config{}, bus)
	defer p.Close()
	_, events, unsubscribe := bus.Subscribe()
	defer unsubscribe()
	secret := strings.Repeat("a4", 32)
	encoded := base64.RawURLEncoding.EncodeToString([]byte(secret))
	request := httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/faults", strings.NewReader(`{"id":"`+encoded+`","enabled":true,"fault":{"type":"tcp-rst"}}`))
	request.RemoteAddr = "127.0.0.1:12345"
	w := httptest.NewRecorder()
	New(p, bus, Options{}).ServeHTTP(w, request)
	if w.Code != http.StatusCreated {
		t.Fatalf("fault update status = %d", w.Code)
	}
	var event telemetry.Event
	select {
	case event = <-events:
	default:
		t.Fatal("fault update did not publish state")
	}
	if !strings.Contains(string(event.Data), encoded) {
		t.Fatal("event did not preserve the initially safe ID")
	}
	registry := p.SigningSensitive()
	registry.ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + secret}})
	if p.SigningSensitive() != registry || !registry.Matches(secret) {
		t.Fatal("secret was not observed by the original registry")
	}
	if delivered := bus.Filter(event); strings.Contains(string(delivered.Data), encoded) {
		t.Fatal("delivered fault state contained the encoded secret")
	}
}
