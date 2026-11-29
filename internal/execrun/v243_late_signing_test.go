package execrun

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/tape"
)

func TestExecScreensChildOutputAcrossProxyReset(t *testing.T) {
	digest := strings.Repeat("a", 32) + strings.Repeat("b", 32)
	if os.Getenv("GD_RESET_OUTPUT_HELPER") == "1" {
		client := &http.Client{Timeout: 3 * time.Second}
		upstream, err := client.Get(os.Getenv("GLITCHDECK_PROXY_URL") + "/")
		if err != nil {
			t.Fatal("signed response request failed")
		}
		signature := upstream.Header.Get("Stripe-Signature")
		upstream.Body.Close()
		if signature == "" {
			t.Fatal("missing signature fixture")
		}
		fmt.Fprint(os.Stdout, signature)
		reset, err := client.Post(os.Getenv("GLITCHDECK_UI_URL")+"/api/reset", "application/json", nil)
		if err != nil {
			t.Fatal("reset request failed")
		}
		reset.Body.Close()
		if reset.StatusCode != http.StatusOK {
			t.Fatal("proxy reset rejected")
		}
		fmt.Fprint(os.Stderr, signature)
		return
	}
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Stripe-Signature", "v1="+digest)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer app.Close()
	t.Setenv("GD_RESET_OUTPUT_HELPER", "1")
	r := Run(t.Context(), tape.Tape{Target: app.URL}, Options{
		Command: []string{os.Args[0], "-test.run=^TestExecScreensChildOutputAcrossProxyReset$"},
		UI:      "127.0.0.1:0", JSON: true, AllowZeroTraffic: true,
	})
	if r.ExitCode != 0 || r.Exec == nil || r.Exec.StdoutTail != "" || r.Exec.StderrTail != "" || !r.Exec.StdoutTruncated || !r.Exec.StderrTruncated {
		t.Fatal("exec did not suppress retained child output after reset")
	}
}

func TestExecScreensStartupFailureWithConfiguredKeys(t *testing.T) {
	const env = "GD_STARTUP_TEST_KEY"
	key := "local-" + strings.Repeat("k", 24)
	t.Setenv(env, key)
	rules := []fault.Rule{{ID: "delivery", Enabled: true, Fault: fault.Fault{Type: "dup-webhook", Params: map[string]any{
		"signing": map[string]any{"scheme": "stripe", "secret_env": env},
	}}}}
	step := tape.Step{HTTP: &tape.HTTP{Signing: &signing.Config{Scheme: "stripe", SecretEnv: env}}}
	for i, doc := range []tape.Tape{{Script: []tape.Step{step}}, {Rules: rules}, {ConfigChanges: []tape.ConfigChange{{Rules: rules}}}} {
		r := Run(t.Context(), doc, Options{TapePath: key + ".yaml", Command: []string{os.Args[0]}, Target: "://" + key})
		raw, err := json.Marshal(r)
		if err != nil || r.ExitCode != 2 || r.Tape != "[redacted]" || strings.Contains(string(raw), key) {
			t.Errorf("startup result was not screened for signing config %d", i)
		}
	}
}

func TestExecDirectAssertionObservesSignatureHeadersAndTrailers(t *testing.T) {
	for _, trailer := range []bool{false, true} {
		digest := strings.Repeat("c", 32) + strings.Repeat("d", 32)
		app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if trailer {
				w.Header().Set("Trailer", "Stripe-Signature")
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
			}
			w.Header().Set("Stripe-Signature", "v1="+digest)
			_, _ = io.WriteString(w, `{"actual":"`+digest+`"}`)
		}))
		doc := tape.Tape{Version: 2, Target: app.URL, Assertions: []tape.Assertion{{Name: "direct", HTTPGet: "/", Direct: true, JSONEq: map[string]any{"actual": "ordinary"}}}}
		r := Run(t.Context(), doc, Options{Command: []string{os.Args[0], "-test.run=^$"}, JSON: true, AllowZeroTraffic: true})
		app.Close()
		if len(r.Assertions) != 1 || len(r.Assertions[0].Failures) != 1 || !strings.Contains(r.Assertions[0].Failures[0], "REDACTED") || strings.Contains(r.Assertions[0].Failures[0], digest) {
			t.Errorf("direct assertion retained signing material (trailer=%t)", trailer)
		}
	}
}
