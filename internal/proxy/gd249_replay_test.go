package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hardw00t/glitchdeck/internal/fault"
)

func TestGD249V9ReplaySignatureTrailers(t *testing.T) {
	const env = "GD249_REPLAY_KEY"
	const secret = "fixture-replay-key"
	t.Setenv(env, secret)
	for _, mode := range []string{"fresh", "preserve"} {
		t.Run(mode, func(t *testing.T) {
			var deliveries atomic.Int32
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				deliveries.Add(1)
				_, _ = io.Copy(io.Discard, r.Body)
				if mode == "fresh" {
					if _, ok := verifyStripeDelivery(r.Header.Get("Stripe-Signature"), secret, "payload", time.Now().Unix()); !ok {
						t.Error("fresh replay did not carry a valid signature header")
					}
					if len(r.Trailer.Values("Stripe-Signature")) != 0 {
						t.Error("fresh replay retained signature trailers")
					}
				} else if r.Header.Get("Stripe-Signature") != "old-header" || len(r.Trailer.Values("Stripe-Signature")) != 2 {
					t.Error("preserve replay changed the signature header or trailers")
				}
				if r.Trailer.Get("X-Checksum") != "unchanged" {
					t.Error("replay lost an unrelated trailer")
				}
				w.WriteHeader(http.StatusNoContent)
			}))
			defer upstream.Close()
			params := map[string]any{"signing": map[string]any{"scheme": "stripe", "secret_env": env, "mode": mode}}
			p := webhookProxy(t, upstream, params)
			req := webhookRequest("/", "payload")
			req.Header.Set("Stripe-Signature", "old-header")
			req.Trailer = http.Header{"Stripe-Signature": {"old-trailer"}, "stripe-signature": {"other-trailer"}, "X-Checksum": {"unchanged"}}
			p.sendReplay(t.Context(), req, []byte("payload"), 1, p.generation, &fault.Rule{ID: "delivery"}, params, 1, nil, "", 0)
			if deliveries.Load() != 1 {
				t.Error("expected one replay delivery")
			}
			//lint:ignore SA1008 the non-canonical trailer key is deliberate
			if len(req.Trailer) != 3 || strings.Join(req.Trailer["Stripe-Signature"], "") != "old-trailer" || strings.Join(req.Trailer["stripe-signature"], "") != "other-trailer" || req.Trailer.Get("X-Checksum") != "unchanged" {
				t.Error("replay mutated the source trailers")
			}
		})
	}
}
