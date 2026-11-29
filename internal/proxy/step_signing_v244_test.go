package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
)

func TestStepSignerFailureStopsTimeoutRetries(t *testing.T) {
	var arrivals atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { arrivals.Add(1) }))
	defer upstream.Close()
	p := webhookProxy(t, upstream, map[string]any{"mode": "timeout_retry", "count": 3, "delay_ms": 0})
	p.SetOptions(Options{AllowLoopbackEgress: true, TakeStepSigner: func(string) func(http.Header) bool { return func(http.Header) bool { return false } }})
	w := httptest.NewRecorder()
	p.ServeHTTP(w, webhookRequest("/", "payload"))
	settleReplays(t, p)
	if w.Code != http.StatusBadGateway || arrivals.Load() != 0 {
		t.Fatal("failed signing allowed an upstream delivery or did not fail the request")
	}
}

func TestStepSignerAppliesToWebSocketHandshake(t *testing.T) {
	signature := "synthetic_" + "signature"
	var seen atomic.Bool
	var arrivals atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arrivals.Add(1)
		seen.Store(r.Header.Get("Stripe-Signature") == signature)
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer upstream.Close()
	target, err := ParseTarget(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	p := New(target, fault.Config{}, nil)
	defer p.Close()
	p.SetOptions(Options{AllowLoopbackEgress: true, TakeStepSigner: func(string) func(http.Header) bool {
		return func(h http.Header) bool { h.Set("Stripe-Signature", signature); return true }
	}})
	r := httptest.NewRequest("GET", "/", nil)
	r.Host = "localhost"
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set("Upgrade", "websocket")
	r.Header.Set("Sec-WebSocket-Version", "13")
	r.Header.Set("Sec-WebSocket-Key", "MDEyMzQ1Njc4OWFiY2RlZg==")
	p.ServeHTTP(httptest.NewRecorder(), r)
	if !seen.Load() {
		t.Fatal("websocket handshake was not signed")
	}
	p.SetOptions(Options{AllowLoopbackEgress: true, TakeStepSigner: func(string) func(http.Header) bool { return func(http.Header) bool { return false } }})
	w := httptest.NewRecorder()
	p.ServeHTTP(w, r)
	if arrivals.Load() != 1 || w.Code != http.StatusBadGateway {
		t.Fatal("failed websocket signing reached upstream")
	}
}

func TestStepSignerRunsForTransportRetry(t *testing.T) {
	var arrivals, signed atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := arrivals.Add(1)
		if n == 2 {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				conn.Close()
			}
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()
	target, err := ParseTarget(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	p := New(target, fault.Config{}, nil)
	defer p.Close()
	var steps atomic.Int32
	p.SetOptions(Options{AllowLoopbackEgress: true, TakeStepSigner: func(string) func(http.Header) bool {
		if steps.Add(1) == 1 {
			return nil
		}
		return func(h http.Header) bool {
			n := signed.Add(1)
			h.Set("Stripe-Signature", "synthetic_"+strings.Repeat("x", int(n)))
			return n == 1
		}
	}})
	request := func() *http.Request {
		r := httptest.NewRequest("GET", "/", nil)
		r.Host = "localhost"
		return r
	}
	p.ServeHTTP(httptest.NewRecorder(), request())
	w := httptest.NewRecorder()
	p.ServeHTTP(w, request())
	if signed.Load() != 2 || arrivals.Load() != 2 || w.Code != http.StatusBadGateway {
		t.Fatal("retry did not fail closed after signing failed")
	}
}
