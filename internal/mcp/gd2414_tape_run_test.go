package mcp

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/signing"
)

func TestGD2414TapeRunUsesBothRegistries(t *testing.T) {
	for _, name := range []string{"stable", "live registry changes", "runner registry changes", "live registry reset after prepare"} {
		t.Run(name, func(t *testing.T) {
			s := NewServer(nil, nil, Options{})
			s.p = proxy.New(nil, fault.Config{}, s.bus)
			t.Cleanup(s.p.Close)
			secret := "fixture-" + "live-key"
			t.Setenv("GD2414_LIVE_KEY", secret)
			t.Setenv("GD2414_ADDED_KEY", "fixture-"+"added-key")
			(signing.Config{SecretEnv: "GD2414_LIVE_KEY"}).ObserveSecret(s.p.SigningSensitive())
			embedded := base64.StdEncoding.EncodeToString([]byte(`{"password":"` + secret + `"}`))
			digest := strings.Repeat("87", 32)
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/change" {
					switch name {
					case "live registry changes":
						(signing.Config{SecretEnv: "GD2414_ADDED_KEY"}).ObserveSecret(s.p.SigningSensitive())
					case "runner registry changes":
						w.Header().Set("Stripe-Signature", "v1="+strings.Repeat("23", 32))
					}
					w.WriteHeader(http.StatusNoContent)
					return
				}
				w.Header().Set("Stripe-Signature", "v1="+digest)
				_ = json.NewEncoder(w).Encode(map[string]string{
					"live": base64.RawStdEncoding.EncodeToString([]byte(secret)), "runner": base64.StdEncoding.EncodeToString([]byte(digest)), "ordinary": "ordinary-actual",
					"embedded": embedded,
				})
			}))
			defer upstream.Close()
			raw, _ := json.Marshal(map[string]string{"tape_yaml": "version: 2\ntarget: " + upstream.URL + `
assertions:
- {name: mismatch, http_get: /, json_eq: {live: want, runner: want, ordinary: want, embedded: want}}
- {name: change, http_get: /change, expect_status: 204}
`})
			run, _, problem := s.prepareTapeRun(raw)
			if problem != nil || run == nil {
				t.Fatal("could not prepare tape fixture")
			}
			if name == "live registry reset after prepare" {
				s.p.Reset()
			}
			result := run(t.Context())
			assertions, ok := result["assertions"].([]any)
			if !ok || len(assertions) != 2 {
				t.Fatalf("expected two assertions: %v", result["error"])
			}
			failures := assertions[0].(map[string]any)["failures"].([]string)
			got := strings.Join(failures, "\n")
			if len(failures) != 4 || strings.Contains(got, embedded) || strings.Contains(got, base64.RawStdEncoding.EncodeToString([]byte(secret))) ||
				strings.Contains(got, base64.StdEncoding.EncodeToString([]byte(digest))) || strings.Contains(got, "ordinary-actual") != (name == "stable") {
				t.Fatal("failure previews used stale registry coverage or hid stable ordinary values")
			}
		})
	}
}
