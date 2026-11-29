package proxy

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hardw00t/glitchdeck/internal/fault"
)

// N8: each replay must read the key after TLS, and late failure stops a retry chain.
func TestGD245N8ReplaySignsAfterHandshake(t *testing.T) {
	const env = "GD245_REPLAY_KEY"
	for _, mode := range []string{"sequential", "concurrent", "timeout_retry"} {
		t.Run(mode, func(t *testing.T) {
			initial, rotated := strings.Repeat("initial-", 3), strings.Repeat("rotated-", 3)
			t.Setenv(env, initial)
			var handshakes, deliveries atomic.Int32
			h2 := mode == "concurrent"
			upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-Glitchdeck-Replay") == "" {
					w.WriteHeader(http.StatusNoContent)
					return
				}
				deliveries.Add(1)
				if (r.ProtoMajor == 2) != h2 {
					t.Error("replay negotiated the wrong HTTP protocol")
				}
				if mode == "timeout_retry" {
					t.Error("replay was written after its key disappeared")
				} else if _, ok := verifyStripeDelivery(r.Header.Get("Stripe-Signature"), rotated, "payload", time.Now().Unix()); !ok {
					t.Error("replay did not use the key available after acquisition")
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			defer upstream.Close()
			upstream.EnableHTTP2 = h2
			upstream.TLS = &tls.Config{GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
				handshakes.Add(1)
				key := rotated
				if mode == "timeout_retry" {
					key = ""
				}
				return nil, os.Setenv(env, key)
			}}
			upstream.StartTLS()
			roots := x509.NewCertPool()
			roots.AddCert(upstream.Certificate())
			params := map[string]any{"mode": mode, "count": 3, "delay_ms": 0, "replay_header": true,
				"signing": map[string]any{"scheme": "stripe", "secret_env": env}}
			p := webhookProxy(t, upstream, params)
			p.SetOptions(Options{AllowLoopbackEgress: true, UpstreamCA: roots})
			rule := &fault.Rule{ID: "delivery", Fault: fault.Fault{Type: "dup-webhook"}}
			req := webhookRequest("/", "payload")
			// R1: the old header must not be validated or sent for a fresh replay.
			req.Header.Set("Stripe-Signature", "old\nplaceholder")
			if mode == "timeout_retry" {
				release := p.timeoutReplays(req, []byte("payload"), 1, p.generation, rule, params)
				release(true, "timeout", 504, 0)
				settleReplays(t, p)
				stats := p.AppliedFaults()
				if handshakes.Load() != 1 || deliveries.Load() != 0 || len(stats) != 1 || stats[0].Count != 0 || stats[0].Replays.Sent != 0 || stats[0].Replays.Outcomes["signing_secret_missing"] != 1 {
					t.Fatal("late signing failure was not recorded as a single unsent attempt")
				}
				return
			}
			p.sendReplay(t.Context(), req, []byte("payload"), 1, p.generation, rule, params, 1, nil, "", 0)
			if handshakes.Load() != 1 || deliveries.Load() != 1 {
				t.Fatal("expected exactly one replay delivery over TLS")
			}
		})
	}
}
