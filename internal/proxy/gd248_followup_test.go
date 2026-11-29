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

func TestGD248_U12_ObservedSigningUsesProtectedTransport(t *testing.T) {
	p := New(nil, fault.Config{}, nil)
	defer p.Close()
	ctx := context.Background()
	ordinary := p.transportFor(ctx, false)
	p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + strings.Repeat("ab", 32)}})
	protected := p.transportFor(ctx, false)
	if ordinary == protected || !protected.DisableKeepAlives || ordinary.DisableKeepAlives {
		t.Fatal("observed signing did not select an isolated protected transport")
	}
}

func TestGD248_U4_ResetRetiresIdleTransport(t *testing.T) {
	closed := make(chan struct{}, 1)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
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
	transport := p.transportFor(ctx, false)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, server.URL, nil)
	resp, err := transport.RoundTrip(req)
	if err != nil {
		t.Fatal("fixture request failed")
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	p.Reset()
	if p.transportFor(ctx, false) == transport {
		t.Fatal("reset retained old transport")
	}
	select {
	case <-closed:
	case <-time.After(time.Second):
		t.Fatal("reset did not close idle connection")
	}
}

func TestGD248_U13_FoldedPreviewBudget(t *testing.T) {
	preview := strings.TrimSpace(strings.Repeat(strings.Repeat("A", 9)+" ", 25))
	p := New(nil, fault.Config{}, nil)
	defer p.Close()
	if !safeBodyPreview(p.SigningSensitive(), preview, false) {
		t.Fatal("bounded folded and standalone passes suppressed safe history")
	}
}
