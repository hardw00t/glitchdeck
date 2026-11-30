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
			want := tc.path
			if args[0] == "exec" {
				want = "invalid tape: [redacted]"
			}
			if code != 2 || !strings.Contains(out, want) || strings.Contains(out, secret) {
				t.Errorf("%s did not safely reject invalid signing (exit %d)", args[0], code)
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

func TestStripeSigningSuppressesReflectedAssertionValues(t *testing.T) {
	t.Setenv("STRIPE_WEBHOOK_SECRET", "whsec_"+"test_"+strings.Repeat("r", 20))
	var digest atomic.Value
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			if _, value, ok := strings.Cut(r.Header.Get("Stripe-Signature"), ",v1="); ok {
				digest.Store(value)
			}
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"diagnostic": digest.Load()})
	}))
	defer app.Close()
	file := filepath.Join(t.TempDir(), "signed-reflection.yaml")
	data := `version: 2
script:
  - http:
      method: POST
      path: /stripe
      signing: {scheme: stripe, secret_env: STRIPE_WEBHOOK_SECRET}
assertions:
  - name: verify outcome
    http_get: /state
    json_eq: {diagnostic: safe}
`
	if err := os.WriteFile(file, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	code, out := launchOutput(t, "test", "--json", "--target", app.URL, file)
	value, _ := digest.Load().(string)
	if code != 1 || value == "" || strings.Contains(out, value) {
		t.Fatalf("expected failed assertion without the reflected signature (exit=%d)", code)
	}
}

func TestStripeSigningSuppressesReflectedTransportErrors(t *testing.T) {
	t.Setenv("STRIPE_WEBHOOK_SECRET", "whsec_"+"test_"+strings.Repeat("s", 20))
	for _, tc := range []struct{ name, rules, signing string }{
		{"script", "", "      signing: {scheme: stripe, secret_env: STRIPE_WEBHOOK_SECRET}\n"},
		{"replay", "rules: [{id: dup, enabled: true, fault: {type: dup-webhook, params: {delay_ms: 0, signing: {scheme: stripe, secret_env: STRIPE_WEBHOOK_SECRET}}}}]\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reflected atomic.Bool
			app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				signature := r.Header.Get("Stripe-Signature")
				if signature == "" {
					return
				}
				conn, rw, err := w.(http.Hijacker).Hijack()
				if err != nil {
					t.Error("could not inject the transport error")
					return
				}
				defer conn.Close()
				fmt.Fprintf(rw, "HTTP/1.1 %s invalid\r\n\r\n", signature)
				reflected.Store(rw.Flush() == nil)
			}))
			defer app.Close()
			file := filepath.Join(t.TempDir(), "signed-transport.yaml")
			data := "version: 2\n" + tc.rules + "script:\n  - http:\n      method: POST\n      path: /stripe\n" + tc.signing
			if err := os.WriteFile(file, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			errReader, errWriter, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer errReader.Close()
			defer errWriter.Close()
			oldStderr := os.Stderr
			defer func() { os.Stderr = oldStderr }()
			os.Stderr = errWriter
			code, out := launchOutput(t, "test", "--json", "--target", app.URL, file)
			_ = errWriter.Close()
			stderr, err := io.ReadAll(errReader)
			if err != nil || code == 0 || !reflected.Load() || strings.Contains(out, "v1=") || strings.Contains(string(stderr), "v1=") {
				t.Fatalf("expected a transport failure without the reflected signature (exit=%d)", code)
			}
		})
	}
}

func TestStripeMissingReplaySecretInRenderedReports(t *testing.T) {
	t.Setenv("STRIPE_WEBHOOK_SECRET", "")
	var received atomic.Int32
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received.Add(1)
	}))
	defer app.Close()
	dir := t.TempDir()
	file, report := filepath.Join(dir, "missing.yaml"), filepath.Join(dir, "report.json")
	data := `version: 2
script: [{http: {path: /}}]
rules:
  - id: dup
    enabled: true
    fault:
      type: dup-webhook
      params: {delay_ms: 0, signing: {scheme: stripe, secret_env: STRIPE_WEBHOOK_SECRET}}
expect:
  faults: [{rule: dup, min_applied: 1}]
`
	if err := os.WriteFile(file, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	want := "signing_secret_missing: STRIPE_WEBHOOK_SECRET"
	code, out := launchOutput(t, "test", "--target", app.URL, "--report", report, file)
	if code != 1 || received.Load() != 1 || !strings.Contains(out, want) {
		t.Fatalf("test did not diagnose the skipped replay (exit=%d, received=%d)", code, received.Load())
	}
	for _, opts := range [][]string{{}, {"--github"}, {"--junit"}} {
		args := append(append([]string{"report"}, opts...), report)
		code, out = launchOutput(t, args...)
		if code != 0 || !strings.Contains(strings.ReplaceAll(out, `\_`, "_"), want) {
			t.Errorf("report %v did not render the missing environment name (exit=%d)", opts, code)
		}
	}
}
