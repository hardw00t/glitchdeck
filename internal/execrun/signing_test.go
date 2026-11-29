package execrun

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/signing"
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

func TestExecControlRejectsLiveSigningWithoutOutputProtection(t *testing.T) {
	const child = "GD241_CONTROL_CHILD"
	const rule = `{"id":"delivery","enabled":true,"fault":{"type":"dup-webhook","params":{"signing":{"scheme":"stripe","secret_env":"GD241_TEST_KEY"}}}}`
	if os.Getenv(child) != "" {
		for _, change := range []struct{ method, path, body string }{
			{"POST", "/api/faults", strings.Replace(rule, `"delivery"`, `"new-rule"`, 1)},
			{"POST", "/api/faults", rule},
			{"PUT", "/api/faults/delivery", rule},
			{"PATCH", "/api/faults/delivery", `{"params":{"signing":{"scheme":"stripe","secret_env":"GD241_TEST_KEY"}}}`},
			{"PUT", "/api/faults", `{"rules":[` + rule + `]}`},
			{"POST", "/api/tape/import", `{"version":2,"target":"demo","rules":[` + rule + `]}`},
			{"POST", "/api/tape/import", `{"version":2,"target":"demo","rules":[` + rule + `,` + rule + `]}`},
		} {
			req, err := http.NewRequestWithContext(t.Context(), change.method, os.Getenv("GLITCHDECK_UI_URL")+change.path, strings.NewReader(change.body))
			if err != nil {
				t.Fatal("could not construct control request")
			}
			req.Header.Set("Accept", "application/json")
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal("control request failed")
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest || err != nil ||
				!strings.Contains(string(body), "child output protection") ||
				strings.Contains(string(body), "GD241_TEST_KEY") || strings.Contains(string(body), "delivery") ||
				strings.Contains(string(body), "new-rule") {
				t.Errorf("%s %s: expected a fixed signing rejection, got status %d", change.method, change.path, resp.StatusCode)
			}
		}
		return
	}

	t.Setenv(child, "1")
	doc, err := tape.Decode(strings.NewReader(`version: 2
target: demo
rules: [{id: delivery, enabled: false, fault: {type: dup-webhook}}]
`))
	if err != nil {
		t.Fatal(err)
	}
	report := Run(t.Context(), doc, Options{UI: "127.0.0.1:0", JSON: true, AllowZeroTraffic: true,
		Command: []string{os.Args[0], "-test.run=^TestExecControlRejectsLiveSigningWithoutOutputProtection$"}})
	if !report.OK {
		t.Fatalf("control checks failed: exit=%d\n%s", report.ExitCode, report.Exec.StdoutTail)
	}
}

func TestSignedExecReportOmitsChildArgv(t *testing.T) {
	const env = "GD241_TEST_KEY"
	secret := strings.Repeat("sample", 5)
	t.Setenv(env, secret)
	doc, err := tape.Decode(strings.NewReader(`version: 2
target: demo
rules: [{id: delivery, enabled: false, fault: {type: dup-webhook, params: {signing: {scheme: stripe, secret_env: GD241_TEST_KEY}}}}]
`))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		cmd  []string
		code int
	}{
		{"started", []string{os.Args[0], "-test.run=^$", "--", secret}, 0},
		{"startup failure", []string{filepath.Join(t.TempDir(), secret), secret}, 127},
	} {
		t.Run(tc.name, func(t *testing.T) {
			report := Run(t.Context(), doc, Options{Command: tc.cmd, JSON: true, AllowZeroTraffic: true})
			data, err := json.Marshal(report)
			if err != nil || report.ExitCode != tc.code || strings.Contains(string(data), secret) || len(report.Exec.Cmd) > 1 {
				t.Fatalf("unexpected exit or command data exposed (exit=%d)", report.ExitCode)
			}
		})
	}
}

func TestSigningTransportsDoNotReuseIdleConnections(t *testing.T) {
	for _, signed := range []bool{false, true} {
		t.Run(fmt.Sprintf("signing=%t", signed), func(t *testing.T) {
			var mu sync.Mutex
			peers := map[string][]string{}
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				peers[r.URL.Path] = append(peers[r.URL.Path], r.RemoteAddr)
				mu.Unlock()
				w.WriteHeader(http.StatusNoContent)
			}))
			defer upstream.Close()

			doc := tape.Tape{Target: upstream.URL}
			if signed {
				doc.Script = []tape.Step{{HTTP: &tape.HTTP{
					Signing: &signing.Config{Scheme: "stripe", SecretEnv: "GD241_TEST_KEY"},
				}}}
			}
			for range 2 {
				doc.Assertions = append(doc.Assertions,
					tape.Assertion{HTTPGet: "/direct", Direct: true, ExpectStatus: http.StatusNoContent},
					tape.Assertion{HTTPGet: "/proxied", ExpectStatus: http.StatusNoContent})
			}
			report := Run(t.Context(), doc, Options{AllowZeroTraffic: true, JSON: true, Command: []string{os.Args[0], "-test.run=^$"}})
			if !report.OK {
				t.Fatalf("assertions failed: exit=%d", report.ExitCode)
			}
			mu.Lock()
			defer mu.Unlock()
			for _, path := range []string{"/direct", "/proxied"} {
				got := peers[path]
				if len(got) != 2 || (got[0] != got[1]) != signed {
					t.Errorf("%s: expected two requests with connection reuse=%t", path, !signed)
				}
			}
		})
	}
}

func TestExecScreensDeniedHostSnapshotAfterAssertions(t *testing.T) {
	const child = "GD241_DENIAL_CHILD"
	const keyEnv = "GD241_DENIAL_KEY"
	if os.Getenv(child) == "1" {
		proxyURL, err := url.Parse(os.Getenv("GLITCHDECK_PROXY_URL"))
		if err != nil {
			t.Fatal("invalid fixture proxy URL")
		}
		client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
		defer client.CloseIdleConnections()
		for _, host := range []string{os.Getenv(keyEnv) + ".test", "ordinary.test"} {
			resp, err := client.Get("http://" + host + "/")
			if err != nil {
				t.Fatal("fixture request failed")
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("expected a denial, got %d", resp.StatusCode)
			}
		}
		return
	}
	key := strings.Repeat("sample", 4)
	t.Setenv(child, "1")
	t.Setenv(keyEnv, key)
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer receiver.Close()
	doc := tape.Tape{
		Target: receiver.URL,
		ConfigChanges: []tape.ConfigChange{{BeforeSeq: 1, Rules: []fault.Rule{{
			ID: "delivery", Enabled: true, Match: fault.Match{PathPrefix: "/webhooks"},
			Fault: fault.Fault{Type: "dup-webhook", Params: map[string]any{
				"signing": map[string]any{"scheme": "stripe", "secret_env": keyEnv},
			}},
		}}}},
		Assertions: []tape.Assertion{{HTTPGet: "/ready", ExpectStatus: http.StatusNoContent}},
	}
	result := Run(t.Context(), doc, Options{DetachStdio: true, AllowZeroTraffic: true,
		Command: []string{os.Args[0], "-test.run=^TestExecScreensDeniedHostSnapshotAfterAssertions$"}})
	data, err := json.Marshal(result)
	if !result.OK || err != nil || result.Exec.Traffic.EgressDenied != 2 ||
		result.Exec.Traffic.RequestsTotal != 2 || result.Summary.RequestsTotal != 3 ||
		strings.Join(result.Exec.Traffic.EgressDeniedHosts, ",") != "ordinary.test" ||
		!strings.Contains(strings.Join(result.Exec.Warnings, "\n"), "egress denied 2 (hosts: ordinary.test)") ||
		strings.Contains(string(data), key) {
		t.Fatalf("denial snapshot was not safely reported (exit=%d)", result.ExitCode)
	}
}
