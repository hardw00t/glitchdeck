package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/signing"
)

func TestGD2410FileTapeAndAssertionLabels(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer upstream.Close()
	dir := t.TempDir()
	s := NewServer(nil, nil, Options{Workdir: dir})
	s.p = proxy.New(nil, fault.Config{}, s.bus)
	t.Cleanup(s.p.Close)
	liveKey := "live-" + strings.Repeat("L", 24)
	runKey := "run-" + strings.Repeat("R", 24)
	t.Setenv("GD2410_TAPE_LIVE_KEY", liveKey)
	t.Setenv("GD2410_TAPE_RUN_KEY", runKey)
	(signing.Config{SecretEnv: "GD2410_TAPE_LIVE_KEY"}).ObserveSecret(s.p.SigningSensitive())
	for _, credential := range []string{"gh" + "p_" + strings.Repeat("A", 36), liveKey, runKey} {
		name := credential + ".yaml"
		doc := "version: 2\ntarget: " + upstream.URL + "\nassertions:\n  - name: " + credential + "\n    http_get: /\n    expect_status: 200\n" +
			"rules: [{id: fixture, enabled: true, match: {path_prefix: /unmatched}, fault: {type: dup-webhook, params: {delay_ms: 0, signing: {scheme: stripe, secret_env: GD2410_TAPE_RUN_KEY}}}}]\n"
		if err := os.WriteFile(filepath.Join(dir, name), []byte(doc), 0600); err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(map[string]string{"tape_path": name})
		run, result, problem := s.prepareTapeRun(raw)
		if problem != nil || run == nil {
			t.Fatal("could not prepare tape fixture")
		}
		result = run(context.Background())
		assertions, ok := result["assertions"].([]any)
		if result["tape"] != "[redacted]" || !ok || len(assertions) != 1 {
			t.Fatal("tape label not screened or assertion result missing")
		}
		item := assertions[0].(map[string]any)
		want := "[redacted]"
		if credential == runKey {
			want = "REDACTED" // The tape runner already screens its own registry.
		}
		if item["name"] != want || item["passed"] != true {
			t.Fatal("assertion label not screened or assertion result changed")
		}
	}
}
