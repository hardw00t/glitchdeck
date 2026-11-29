package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestStripeSignedExampleCLI(t *testing.T) {
	const env = "STRIPE_WEBHOOK_SECRET"
	const fixture = "../../examples/tapes/your-app-stripe-signed-replay.tape.yaml"
	secret := "whsec_" + "live_" + strings.Repeat("z", 20)
	for _, tc := range []struct {
		name                        string
		idempotent, missing         bool
		processed, deliveries, exit int
	}{
		{"without idempotency", false, false, 2, 2, 0},
		{"with idempotency", true, false, 1, 2, 0},
		{"without secret", false, true, 0, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(env, secret)
			if tc.missing {
				if err := os.Unsetenv(env); err != nil {
					t.Fatal(err)
				}
			}
			var deliveries, processed atomic.Int32
			var ids sync.Map
			app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				deliveries.Add(1)
				body, err := io.ReadAll(r.Body)
				stamp, signature, found := strings.Cut(r.Header.Get("Stripe-Signature"), ",v1=")
				secs, parseErr := strconv.ParseInt(strings.TrimPrefix(stamp, "t="), 10, 64)
				digest, decodeErr := hex.DecodeString(signature)
				mac := hmac.New(sha256.New, []byte(secret))
				fmt.Fprintf(mac, "%d.%s", secs, body)
				var event struct{ ID string }
				now := time.Now().Unix()
				if err != nil || !found || !strings.HasPrefix(stamp, "t=") || parseErr != nil || decodeErr != nil || secs < now-300 || secs > now+300 || !hmac.Equal(digest, mac.Sum(nil)) || json.Unmarshal(body, &event) != nil || event.ID != "evt_glitchdeck_fixture" {
					t.Error("delivery failed Stripe verification")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if _, seen := ids.LoadOrStore(event.ID, true); !seen || !tc.idempotent {
					processed.Add(1)
				}
			}))
			defer app.Close()
			code, out := launchOutput(t, "test", "--json", "--target", app.URL, fixture)
			if strings.Contains(out, secret) || strings.Contains(out, "v1=") {
				t.Fatal("JSON exposed signing credentials")
			}
			if code != tc.exit || int(deliveries.Load()) != tc.deliveries || int(processed.Load()) != tc.processed || !json.Valid([]byte(out)) {
				t.Fatalf("exit=%d, delivered=%d, processed=%d; report: %s", code, deliveries.Load(), processed.Load(), out)
			}
			if tc.missing && (!strings.Contains(out, "signing_secret_missing") || !strings.Contains(out, env)) {
				t.Fatal("JSON did not identify the missing env name")
			}
		})
	}
}

func TestStripeSigningRejectedByCommands(t *testing.T) {
	secret := "whsec_" + "test_" + strings.Repeat("q", 20)
	const base = "version: 2\ntarget: demo\n"
	for _, tc := range []struct{ yaml, path string }{
		{"script: [{http: {path: /, signing: {scheme: stripe, secret: " + secret + "}}}]", "script[].http.signing.secret"},
		{"rules: [{id: dup, fault: {type: dup-webhook, params: {signing: {scheme: " + secret + ", secret_env: ENV}}}}]", "rules[].fault.params.signing.scheme"},
	} {
		file := filepath.Join(t.TempDir(), "invalid.yaml")
		if err := os.WriteFile(file, []byte(base+tc.yaml), 0600); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{"validate", file}, {"test", "--json", file}, {"exec", "--json", "--tape", file, "--", "true"}} {
			code, out := launchOutput(t, args...)
			if code != 2 || !strings.Contains(out, tc.path) || strings.Contains(out, secret) {
				t.Errorf("%s did not safely reject signing at %s (exit %d)", args[0], tc.path, code)
			}
		}
	}
}

func TestStripeScriptPreservesHeaderWithoutSecret(t *testing.T) {
	t.Setenv("STRIPE_WEBHOOK_SECRET", "")
	const header = "t=1,v1=stale-fixture"
	var received atomic.Int32
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Stripe-Signature") != header {
			t.Error("script changed the preserved signature")
		}
		received.Add(1)
	}))
	defer app.Close()
	file := filepath.Join(t.TempDir(), "preserve.yaml")
	data := `version: 2
script:
  - http:
      method: POST
      path: /
      headers: {Stripe-Signature: "` + header + `"}
      signing: {scheme: stripe, secret_env: STRIPE_WEBHOOK_SECRET, mode: preserve}
`
	if err := os.WriteFile(file, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	code, out := launchOutput(t, "test", "--json", "--target", app.URL, file)
	if code != 0 || received.Load() != 1 || strings.Contains(out, header) {
		t.Fatalf("script preserve exit=%d received=%d", code, received.Load())
	}
}
