package proxy

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func fixtureStripeHeader(secret, body string, timestamp int64) string {
	mac := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(mac, "%d.%s", timestamp, body)
	return fmt.Sprintf("t=%d,v1=%x", timestamp, mac.Sum(nil))
}

func verifyStripeDelivery(header, secret, body string, now int64) (int64, bool) {
	parts := strings.Split(header, ",")
	if len(parts) != 2 || !strings.HasPrefix(parts[0], "t=") || !strings.HasPrefix(parts[1], "v1=") {
		return 0, false
	}
	stamp, err := strconv.ParseInt(parts[0][2:], 10, 64)
	if err != nil || stamp < now-300 || stamp > now+300 {
		return 0, false
	}
	digest, err := hex.DecodeString(parts[1][3:])
	mac := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(mac, "%d.%s", stamp, body)
	return stamp, err == nil && hmac.Equal(digest, mac.Sum(nil))
}

func TestStripeSignedWebhookReplays(t *testing.T) {
	const env = "STRIPE_WEBHOOK_SECRET"
	secret := "whsec_" + "test_" + strings.Repeat("f", 20)
	for _, tc := range []struct {
		mode, signing                         string
		count, originals, delay, clientStatus int
	}{
		{"sequential", "", 3, 1, 10, 200},
		{"concurrent", "fresh", 11, 5, 0, 200},
		{"timeout_retry", "fresh", 2, 1, 1100, 504},
		{"sequential", "preserve", 2, 1, 0, 200},
	} {
		t.Run(tc.mode+"/"+tc.signing, func(t *testing.T) {
			t.Setenv(env, secret)
			if tc.signing == "preserve" {
				t.Setenv(env, "")
			}
			var mu sync.Mutex
			seen := map[string]int{}
			originalTime := time.Now().Unix() - 250
			start := time.Now().Unix()
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, err := io.ReadAll(r.Body)
				body := string(b)
				if err != nil {
					t.Error("failed to read webhook")
					return
				}
				header := r.Header.Values("Stripe-Signature")
				if r.Header.Get("X-Glitchdeck-Replay") == "" || tc.signing == "preserve" {
					want := []string{fixtureStripeHeader(secret, body, originalTime), "v0=legacy"}
					if !slices.Equal(header, want) {
						t.Error("original signature header changed")
					}
					if _, ok := verifyStripeDelivery(want[0], secret, body, time.Now().Unix()); !ok {
						t.Error("original failed the verifier")
					}
				} else {
					stamp, ok := verifyStripeDelivery(r.Header.Get("Stripe-Signature"), secret, body, time.Now().Unix())
					if len(header) != 1 || !ok || stamp < start || tc.delay >= 1000 && stamp <= start {
						t.Error("replay lacked a fresh signature for its exact body")
					}
				}
				mu.Lock()
				seen[body]++
				mu.Unlock()
			}))
			defer upstream.Close()
			signing := map[string]any{"scheme": "stripe", "secret_env": env}
			if tc.signing != "" {
				signing["mode"] = tc.signing
			}
			p := webhookProxy(t, upstream, map[string]any{"mode": tc.mode, "count": tc.count, "delay_ms": tc.delay, "replay_header": true, "signing": signing})
			var senders sync.WaitGroup
			for i := range tc.originals {
				senders.Go(func() {
					body := fmt.Sprintf(" {\n \"id\" : \"evt_%d\", \"note\":\"é\" }\n", i)
					r := webhookRequest("/", body)
					r.Header.Add("Stripe-Signature", fixtureStripeHeader(secret, body, originalTime))
					r.Header.Add("Stripe-Signature", "v0=legacy")
					w := httptest.NewRecorder()
					p.ServeHTTP(w, r)
					if w.Code != tc.clientStatus {
						t.Errorf("sender status = %d, want %d", w.Code, tc.clientStatus)
					}
				})
			}
			senders.Wait()
			settleReplays(t, p)
			mu.Lock()
			defer mu.Unlock()
			if len(seen) != tc.originals {
				t.Errorf("received %d distinct bodies, want %d", len(seen), tc.originals)
			}
			for _, got := range seen {
				if got != tc.count {
					t.Errorf("deliveries for body = %d, want %d", got, tc.count)
				}
			}
			stats := p.AppliedFaults()
			if len(stats) != 1 || stats[0].Count != uint64(tc.originals) || stats[0].Replays.Sent != uint64(tc.originals*(tc.count-1)) {
				t.Error("signed replay groups were not counted as applied")
			}
		})
	}
}

func TestStripeReplayMissingSecretNeverDials(t *testing.T) {
	const env = "STRIPE_WEBHOOK_SECRET"
	t.Setenv(env, "")
	for _, mode := range []string{"sequential", "concurrent", "timeout_retry"} {
		t.Run(mode, func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("X-Glitchdeck-Replay") != "" {
					t.Error("unsigned replay reached upstream")
				}
			}))
			defer upstream.Close()
			p := webhookProxy(t, upstream, map[string]any{"mode": mode, "count": 3, "delay_ms": 0, "replay_header": true,
				"signing": map[string]any{"scheme": "stripe", "secret_env": env}})
			p.ServeHTTP(httptest.NewRecorder(), webhookRequest("/", "payload"))
			settleReplays(t, p)
			stats := p.AppliedFaults()
			if len(stats) != 1 || stats[0].Count != 0 || stats[0].Replays.Sent != 0 || stats[0].Replays.Outcomes["signing_secret_missing"] != 2 {
				t.Fatal("skipped replays missing or counted as applied")
			}
			data, err := json.Marshal(stats)
			if err != nil || !strings.Contains(string(data), env) {
				t.Fatal("report omitted the missing env name")
			}
		})
	}
}
