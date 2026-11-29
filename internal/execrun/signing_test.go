package execrun

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/tape"
)

func TestStripeSignedReplayNotRecorded(t *testing.T) {
	if os.Getenv("GD_SIGNING_RECORD_CHILD") == "1" {
		req, err := http.NewRequest(http.MethodPost, os.Getenv("GLITCHDECK_PROXY_URL")+"/stripe", strings.NewReader(`{"id":"evt_record_fixture"}`))
		if err != nil {
			os.Exit(2)
		}
		req.Header.Set("Content-Type", "application/json")
		if os.Getenv("GD_SIGNING_ORIGINAL") == "1" {
			req.Header.Set("Stripe-Signature", "t=1,v1=old")
		}
		fmt.Fprint(os.Stdout, os.Getenv("STRIPE_WEBHOOK_SECRET"))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			os.Exit(2)
		}
		resp.Body.Close()
		return
	}
	const env = "STRIPE_WEBHOOK_SECRET"
	secret := "whsec_" + "live_" + strings.Repeat("c", 20)
	t.Setenv(env, secret)
	t.Setenv("GD_SIGNING_RECORD_CHILD", "1")
	var signed atomic.Int32
	var signature atomic.Value
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/state" {
			if value, ok := signature.Load().(string); ok {
				fmt.Fprint(w, value)
			}
			return
		}
		if r.URL.Path == "/bare" {
			if value, ok := signature.Load().(string); ok {
				_, digest, _ := strings.Cut(value, ",v1=")
				fmt.Fprint(w, digest)
			}
			return
		}
		if value := r.Header.Get("Stripe-Signature"); value != "" {
			signed.Add(1)
			if r.Header.Get("X-Glitchdeck-Replay") != "" {
				signature.Store(value)
				w.Header().Set("Stripe-Signature", value)
				fmt.Fprint(w, value) // Even an echo on the replay response is not recorded.
			}
		}
	}))
	defer server.Close()
	doc, err := tape.Decode(strings.NewReader(fmt.Sprintf(`version: 2
target: %s
rules:
  - id: dup
    enabled: true
    match: {path_prefix: /stripe}
    fault:
      type: dup-webhook
      params: {delay_ms: 0, replay_header: true, signing: {scheme: stripe, secret_env: %s}}
expect:
  faults: [{rule: dup, min_applied: 1}]
`, server.URL, env)))
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "recorded.yaml")
	report := Run(t.Context(), doc, Options{Mode: "record", TapeOut: out, Command: []string{os.Args[0], "-test.run=^TestStripeSignedReplayNotRecorded$"}, JSON: true})
	data, err := os.ReadFile(out)
	if report.ExitCode != 0 || signed.Load() != 1 || err != nil {
		t.Fatalf("record failed: exit=%d signed=%d read=%v", report.ExitCode, signed.Load(), err)
	}
	jsonReport, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{string(data), string(jsonReport)} {
		if strings.Contains(text, secret) || strings.Contains(text, "v1=") {
			t.Fatal("record or report contains signing material")
		}
	}
	recorded, err := tape.Decode(strings.NewReader(string(data)))
	if err != nil || len(recorded.Script) != 1 || len(recorded.Cassettes) != 1 || len(recorded.Rules) != 1 || recorded.Rules[0].Fault.Params["signing"] == nil {
		t.Fatal("recording should contain the original request/response and the signing rule only")
	}

	command := []string{os.Args[0], "-test.run=^TestStripeSignedReplayNotRecorded$"}
	t.Run("exec hides child signing output", func(t *testing.T) {
		for _, detached := range []bool{false, true} {
			r := Run(t.Context(), doc, Options{Command: command, JSON: true, DetachStdio: detached})
			if r.ExitCode != 0 || r.Exec.StdoutBytes < int64(len(secret)) || r.Exec.StdoutTail != "" || r.Exec.StderrTail != "" {
				t.Fatalf("child output was exposed or exec failed (detached=%v, exit=%d)", detached, r.ExitCode)
			}
		}
	})
	t.Run("record retains original signing intent", func(t *testing.T) {
		t.Setenv("GD_SIGNING_ORIGINAL", "1")
		path := filepath.Join(t.TempDir(), "signed-original.yaml")
		r := Run(t.Context(), doc, Options{Mode: "record", TapeOut: path, Command: command, JSON: true})
		raw, err := os.ReadFile(path)
		if r.ExitCode != 0 || err != nil || strings.Contains(string(raw), "v1=") {
			t.Fatalf("could not record a signed original safely (exit=%d)", r.ExitCode)
		}
		recorded, err := tape.Decode(strings.NewReader(string(raw)))
		if err != nil || len(recorded.Script) != 1 || recorded.Script[0].HTTP.Signing == nil || recorded.Script[0].HTTP.Signing.SecretEnv != env {
			t.Fatal("recorded original lost its env-only signing configuration")
		}
		before := signed.Load()
		_, _, err = tape.RunWithReport(t.Context(), recorded, server.URL)
		if err != nil || signed.Load()-before != 2 {
			t.Fatal("the recorded original and its replay must both be signed on playback")
		}
	})
	t.Run("record blocks or redacts reflected signature", func(t *testing.T) {
		doc := doc
		doc.Assertions = []tape.Assertion{{Name: "check state", HTTPGet: "/state", ExpectStatus: 200}}
		for _, redact := range []bool{false, true} {
			path := filepath.Join(t.TempDir(), "reflected.yaml")
			r := Run(t.Context(), doc, Options{Mode: "record", TapeOut: path, Command: command, JSON: true, RedactSecrets: redact})
			raw, err := os.ReadFile(path)
			if !redact {
				if r.ExitCode != 2 || !os.IsNotExist(err) {
					t.Fatal("export did not block a reflected signature")
				}
				continue
			}
			if r.ExitCode != 0 || err != nil || strings.Contains(string(raw), "v1=") || !strings.Contains(string(raw), "REDACTED") {
				t.Fatalf("redacted export failed or contained the reflected signature (exit=%d)", r.ExitCode)
			}
		}
	})
	t.Run("record blocks a detached digest", func(t *testing.T) {
		doc := doc
		doc.Assertions = []tape.Assertion{{Name: "state", HTTPGet: "/bare", ExpectStatus: 200}}
		path := filepath.Join(t.TempDir(), "reflected.yaml")
		r := Run(t.Context(), doc, Options{Mode: "record", TapeOut: path, Command: command, JSON: true})
		if _, err := os.Stat(path); r.ExitCode != 2 || !os.IsNotExist(err) {
			t.Fatal("export did not block a detached replay digest")
		}
	})
	t.Run("record reports missing env without an applied fault", func(t *testing.T) {
		t.Setenv(env, "")
		before := signed.Load()
		path := filepath.Join(t.TempDir(), "missing.yaml")
		r := Run(t.Context(), doc, Options{Mode: "record", TapeOut: path, Command: command, JSON: true})
		if r.ExitCode != 1 || signed.Load() != before || r.Summary.FaultsTriggered != 0 || r.SigningSecretMissing[env] != 1 {
			t.Fatalf("missing secret did not fail closed and report the environment name (exit=%d)", r.ExitCode)
		}
	})
}
