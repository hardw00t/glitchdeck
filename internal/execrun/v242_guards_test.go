package execrun

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/tape"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestExecRegistersFreshScriptKeysBeforeTrafficAndAfterReset(t *testing.T) {
	const fresh, preserve = "GD_FRESH_SCRIPT_TEST_KEY", "GD_PRESERVE_SCRIPT_TEST_KEY"
	if os.Getenv("GD_SCRIPT_KEY_HELPER") == "1" {
		client := &http.Client{Timeout: 3 * time.Second}
		uiURL := os.Getenv("GLITCHDECK_UI_URL")
		proxyURL := os.Getenv("GLITCHDECK_PROXY_URL")
		for iteration := range 2 {
			if iteration == 1 {
				resp, err := client.Post(uiURL+"/api/reset", "application/json", nil)
				if err != nil {
					t.Fatal("reset request failed")
				}
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Fatal("reset was rejected")
				}
			}
			for _, name := range []string{fresh, preserve} {
				resp, err := client.Get(proxyURL + "/" + os.Getenv(name))
				if err != nil {
					t.Fatal("test request failed")
				}
				_, err = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if err != nil || resp.StatusCode != http.StatusNoContent {
					t.Fatal("test response failed")
				}
			}
			deadline := time.Now().Add(time.Second)
			for {
				resp, err := client.Get(uiURL + "/api/history")
				if err != nil {
					t.Fatal("history request failed")
				}
				var events []telemetry.Event
				err = json.NewDecoder(resp.Body).Decode(&events)
				resp.Body.Close()
				if err != nil {
					t.Fatal("history response failed")
				}
				if len(events) == 2 {
					if strings.Contains(string(events[0].Data), os.Getenv(fresh)) || !strings.Contains(string(events[1].Data), os.Getenv(preserve)) {
						t.Fatal("exec did not screen exactly the fresh script key")
					}
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("request evidence incomplete")
				}
				time.Sleep(time.Millisecond)
			}
		}
		return
	}
	t.Setenv("GD_SCRIPT_KEY_HELPER", "1")
	t.Setenv(fresh, strings.Repeat("q", 24))
	t.Setenv(preserve, strings.Repeat("z", 24))
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer upstream.Close()
	tp := tape.Tape{Version: 2, Target: upstream.URL, Script: []tape.Step{
		{HTTP: &tape.HTTP{Method: http.MethodPost, Path: "/fresh", Signing: &signing.Config{Scheme: "stripe", SecretEnv: fresh}}},
		{HTTP: &tape.HTTP{Method: http.MethodPost, Path: "/preserve", Signing: &signing.Config{Scheme: "stripe", SecretEnv: preserve, Mode: "preserve"}}},
	}}
	r := Run(context.Background(), tp, Options{Command: []string{os.Args[0], "-test.run=^TestExecRegistersFreshScriptKeysBeforeTrafficAndAfterReset$"}, UI: "127.0.0.1:0", AllowZeroTraffic: true})
	if r.Exec == nil || r.Exec.ExitCode != 0 || r.ExitCode != 0 {
		t.Fatal("child did not observe fresh script key protection before and after reset")
	}
}

func TestFinalTLSEvidenceScreensLateSigningMaterial(t *testing.T) {
	const env = "GD_TLS_TEST_KEY"
	key := strings.Repeat("q", 24) + ".test"
	t.Setenv(env, key)
	var failures tlsFailureEvidence
	var hosts trafficHosts
	bus := telemetry.New()
	bus.SetObserver(func(event telemetry.Event) { failures.observe(event); hosts.observe(event) })
	bus.Publish("tls_handshake_failed", map[string]string{"host": key, "error": "rejected"})
	bus.Publish("tls_handshake_failed", map[string]string{"host": "clean.test", "error": "rejected"})
	bus.Publish("tls_handshake_failed", map[string]string{"host": "clean.test", "error": key})
	var registry signing.Sensitive
	(signing.Config{SecretEnv: env}).ObserveSecret(&registry)
	count, details := failures.snapshot(&registry)
	if count != 3 || len(details) != 1 || !strings.Contains(string(details[0]), "clean.test") {
		t.Fatal("final TLS evidence did not retain its count and only safe details")
	}
	if hosts.tlsList(&registry) != "clean.test" {
		t.Fatal("final TLS warning host list was not screened")
	}
}
