package proxy

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/hardw00t/glitchdeck/internal/fault"
)

func TestGD2421FreshReplayRecipient(t *testing.T) {
	const env = "GD2421_REPLAY_KEY"
	const body = `{"event":"fixture"}`
	secret := "fixture-" + "replay-key"
	t.Setenv(env, secret)
	t.Setenv("GODEBUG", "")
	headers := make(chan string, 1)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers <- r.Header.Get("Stripe-Signature")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer receiver.Close()
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		headers <- r.Header.Get("Stripe-Signature")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer other.Close()

	const path = "/webhooks/stripe"
	for _, tc := range []struct {
		name, target, request, mode string
		refuse                      bool
	}{
		{"reverse", receiver.URL + "/prefix", path, "fresh", false},
		{"explicit same origin", receiver.URL + "/prefix", receiver.URL + path, "fresh", false},
		{"different port", receiver.URL, other.URL + path, "fresh", true},
		{"different hostname", strings.Replace(receiver.URL, "127.0.0.1", "localhost", 1), receiver.URL + path, "fresh", true},
		{"different scheme", "https" + strings.TrimPrefix(receiver.URL, "http"), receiver.URL + path, "fresh", true},
		{"explicit without target", "", receiver.URL + path, "fresh", true},
		{"preserve to different port", receiver.URL, other.URL + path, "preserve", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var target *url.URL
			if tc.target != "" {
				var err error
				target, err = url.Parse(tc.target)
				if err != nil {
					t.Fatal(err)
				}
			}
			p := New(target, fault.Config{}, nil)
			defer p.Close()
			p.SetOptions(Options{AllowLoopbackEgress: true})
			bindGD250Loopback(t, p)
			params := map[string]any{"signing": map[string]any{"scheme": "stripe", "secret_env": env, "mode": tc.mode}}
			rule := fault.Rule{ID: "delivery"}
			req := webhookRequest(tc.request, body)
			req.Header.Set("Stripe-Signature", "original")
			p.sendReplay(t.Context(), req, []byte(body), 1, p.generation, &rule, params, 1, nil, "", 0)
			stats := p.Stats()[rule.ID].Replays
			select {
			case header := <-headers:
				if tc.refuse {
					t.Fatal("replay reached a receiver outside the configured origin")
				}
				if tc.mode == "preserve" {
					if header != "original" {
						t.Fatal("preserve mode changed the signature")
					}
				} else if _, ok := verifyStripeDelivery(header, secret, body, time.Now().Unix()); !ok {
					t.Fatal("configured receiver did not receive a valid fresh signature")
				}
			default:
				if !tc.refuse || stats == nil || stats.Sent != 0 || stats.Outcomes["signing_recipient_mismatch"] != 1 {
					t.Fatalf("unexpected replay statistics: %+v", stats)
				}
			}
		})
	}
}

func TestGD2421ReplayOriginDefaults(t *testing.T) {
	for _, tc := range []struct {
		recipient, target string
		match             bool
	}{
		{"http://LOCALHOST:80/replay", "http://localhost/configured", true},
		{"https://127.0.0.1:443", "https://127.0.0.1", true},
		{"http://127.0.0.1:443", "http://127.0.0.1", false},
		{"https://127.0.0.1:80", "https://127.0.0.1", false},
		{"https://σ.example", "https://ς.example", false},
		{"https://ς.example", "https://ς.example", false},
		{"https://K.example", "https://k.example", false},
		{"https://XN--3XA.example", "https://xn--3xa.example", true},
	} {
		recipient, err := url.Parse(tc.recipient)
		if err != nil {
			t.Fatal(err)
		}
		target, err := url.Parse(tc.target)
		if err != nil {
			t.Fatal(err)
		}
		if got := sameReplayOrigin(recipient, target); got != tc.match {
			t.Errorf("sameReplayOrigin(%s, %s) = %v, want %v", recipient, target, got, tc.match)
		}
	}
}

func TestGD2421FreshReplayCassetteWithoutTarget(t *testing.T) {
	const env = "GD2421_REPLAY_KEY"
	secret := "fixture-" + "replay-key"
	t.Setenv(env, secret)
	t.Setenv("GODEBUG", "")
	p := New(nil, fault.Config{}, nil)
	defer p.Close()
	p.SetOptions(Options{CassetteUpstream: func(r *http.Request) (*http.Response, error) {
		if _, ok := verifyStripeDelivery(r.Header.Get("Stripe-Signature"), secret, "payload", time.Now().Unix()); !ok {
			t.Error("cassette did not receive a valid fresh signature")
		}
		return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
	}})
	bindGD250Loopback(t, p)
	params := map[string]any{"signing": map[string]any{"scheme": "stripe", "secret_env": env}}
	rule := fault.Rule{ID: "delivery"}
	p.sendReplay(t.Context(), webhookRequest("/webhooks/stripe", "payload"), []byte("payload"), 1, p.generation, &rule, params, 1, nil, "", 0)
	if stats := p.Stats()[rule.ID].Replays; stats == nil || stats.Sent != 1 || stats.Outcomes["ok"] != 1 {
		t.Fatalf("cassette replay changed: %+v", stats)
	}
}
