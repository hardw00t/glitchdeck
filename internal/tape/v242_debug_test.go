package tape

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

func TestFreshScriptRefusesHTTP2Debug(t *testing.T) {
	const env = "GD_SCRIPT_DEBUG_TEST_KEY"
	t.Setenv(env, strings.Repeat("q", 24))
	t.Setenv("GODEBUG", "http2debug=1")
	var calls atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	doc := Tape{Version: 2, Target: upstream.URL, Script: []Step{{HTTP: &HTTP{
		Method: http.MethodPost, Path: "/", Signing: &signing.Config{Scheme: "stripe", SecretEnv: env},
	}}}}
	results, err := Run(t.Context(), doc, "")
	if calls.Load() != 0 {
		t.Error("fresh script was not refused before delivery")
	}
	if err != nil || len(results) != 1 || len(results[0].Failures) != 1 || results[0].Failures[0] != "signing_http2_debug_enabled" {
		t.Fatal("missing fixed signing refusal result")
	}
}
