package proxy

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hardw00t/glitchdeck/internal/fault"
)

func TestGD248_U12_RetiredTransportConnectionClosed(t *testing.T) {
	closed := make(chan struct{}, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "2")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			select {
			case closed <- struct{}{}:
			default:
			}
		}
	}
	server.Start()
	defer server.Close()
	target, err := ParseTarget(server.URL)
	if err != nil {
		t.Fatal("invalid fixture target")
	}
	p := New(target, fault.Config{}, nil)
	defer p.Close()
	ctx := context.WithValue(context.Background(), reverseTargetKey{}, true)
	ordinary := p.transportFor(ctx, false)
	if ordinary.DisableKeepAlives {
		t.Fatal("unprotected transport lost keep-alive")
	}
	// A request that took the transport before retirement still runs on it.
	p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"t=1,v" + "1=" + strings.Repeat("cd", 32)}})
	p.retireUnprotectedTransports()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
	resp, err := ordinary.RoundTrip(req)
	if err != nil {
		t.Fatal("fixture request failed")
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	select {
	case <-closed:
		t.Fatal("fixture closed before request end")
	case <-time.After(100 * time.Millisecond):
	}
	p.mu.Lock()
	p.closeRetiredIdleLocked()
	p.mu.Unlock()
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("retired transport connection stayed idle after request end")
	}
}
