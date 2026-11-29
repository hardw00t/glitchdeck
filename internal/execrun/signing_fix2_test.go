package execrun

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/tape"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
	"github.com/hardw00t/glitchdeck/internal/ui"
)

func TestSigningDebugRefusedBeforeStartupAndLiveActivation(t *testing.T) {
	const env = "GD_FIX2_DEBUG_KEY"
	t.Setenv(env, strings.Repeat("q", 12)+strings.Repeat("r", 12))
	t.Setenv("GODEBUG", "http2debug="+"1")
	rule := fault.Rule{ID: "fresh", Enabled: true, Fault: fault.Fault{Type: "dup-webhook", Params: map[string]any{
		"signing": map[string]any{"scheme": "stripe", "secret_env": env},
	}}}
	cfg := fault.Config{Rules: []fault.Rule{rule}}
	var calls atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { calls.Add(1) }))
	defer upstream.Close()
	doc := tape.Tape{Version: 2, Target: upstream.URL, Rules: cfg.Rules, Script: []tape.Step{{HTTP: &tape.HTTP{Method: http.MethodPost, Path: "/"}}}}
	_, _, err := tape.RunWithTLS(t.Context(), doc, "", "", false)
	if err == nil || err.Error() != "signing_http2_debug_enabled" {
		t.Error("tape run did not refuse fresh rules at startup")
	}
	listened := false
	out := Run(t.Context(), doc, Options{Command: []string{os.Args[0]}, listen: func(network, address string) (net.Listener, error) {
		listened = true
		return nil, net.ErrClosed
	}})
	detail, _ := out.Error.(map[string]string)
	if listened || detail["message"] != "signing_http2_debug_enabled" {
		t.Error("exec did not refuse fresh rules before opening its listener")
	}
	bus := telemetry.New()
	p := proxy.New(nil, fault.Config{}, bus)
	defer p.Close()
	control := ui.New(p, bus, ui.Options{UI: "127.0.0.1:8081"})
	body, _ := json.Marshal(cfg)
	request := httptest.NewRequest(http.MethodPut, "http://127.0.0.1:8081/api/faults", strings.NewReader(string(body)))
	request.RemoteAddr = "127.0.0.1:12345"
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	control.ServeHTTP(response, request)
	if response.Code != http.StatusBadRequest || !strings.Contains(response.Body.String(), "signing_http2_debug_enabled") || len(p.Config().Rules) != 0 {
		t.Error("live control did not refuse activation with a fixed diagnostic")
	}
	if calls.Load() != 0 {
		t.Error("startup refusal allowed upstream traffic")
	}
}

func TestExecRegistersScheduledFreshKeysBeforeTrafficAndAfterReset(t *testing.T) {
	const fresh, preserve = "GD_FRESH_SCRIPT_TEST_KEY", "GD_PRESERVE_SCRIPT_TEST_KEY"
	t.Setenv("GD_SCRIPT_KEY_HELPER", "1")
	t.Setenv(fresh, strings.Repeat("q", 12)+strings.Repeat("r", 12))
	t.Setenv(preserve, strings.Repeat("z", 12)+strings.Repeat("y", 12))
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
	defer upstream.Close()
	rule := func(env, mode string) fault.Rule {
		return fault.Rule{ID: mode, Enabled: true, Fault: fault.Fault{Type: "dup-webhook", Params: map[string]any{
			"signing": map[string]any{"scheme": "stripe", "secret_env": env, "mode": mode},
		}}}
	}
	doc := tape.Tape{Version: 2, Target: upstream.URL, ConfigChanges: []tape.ConfigChange{{BeforeSeq: 100, Rules: []fault.Rule{rule(fresh, "fresh"), rule(preserve, "preserve")}}}}
	r := Run(context.Background(), doc, Options{Command: []string{os.Args[0], "-test.run=^TestExecRegistersFreshScriptKeysBeforeTrafficAndAfterReset$"}, UI: "127.0.0.1:0", AllowZeroTraffic: true})
	if r.Exec == nil || r.Exec.ExitCode != 0 || r.ExitCode != 0 {
		t.Fatal("child did not observe scheduled key protection at startup and after reset")
	}
}

func TestTLSWarningScreensOriginalAuthority(t *testing.T) {
	const env = "GD_FIX2_TLS_KEY"
	key := strings.Repeat("Qr", 12) + ".test"
	t.Setenv(env, key)
	var hosts trafficHosts
	bus := telemetry.New()
	bus.SetObserver(hosts.observe)
	bus.Publish("tls_handshake_failed", map[string]string{"host": strings.ToLower(key)})
	bus.Publish("tls_handshake_failed", map[string]string{"host": key + ":443"})
	bus.Publish("tls_handshake_failed", map[string]string{"host": "Safe.Test"})
	var registry signing.Sensitive
	(signing.Config{SecretEnv: env}).ObserveSecret(&registry)
	if hosts.tlsList(&registry) != "safe.test" {
		t.Fatal("warning did not screen the original authority")
	}
}
