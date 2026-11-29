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
		resp, err := http.Post(os.Getenv("GLITCHDECK_PROXY_URL")+"/stripe", "application/json", strings.NewReader(`{"id":"evt_record_fixture"}`))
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
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if value := r.Header.Get("Stripe-Signature"); value != "" {
			signed.Add(1)
			w.Header().Set("Stripe-Signature", value)
			fmt.Fprint(w, value) // Even an echo on the replay response is not recorded.
		}
	}))
	defer server.Close()
	doc, err := tape.Decode(strings.NewReader(fmt.Sprintf(`version: 2
target: %s
rules:
  - id: dup
    enabled: true
    fault:
      type: dup-webhook
      params: {delay_ms: 0, signing: {scheme: stripe, secret_env: %s}}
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
}
