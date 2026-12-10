package tape

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

func TestGD2419AssertionNameScreensEncodedRegisteredKey(t *testing.T) {
	secret := "opaque-fixture-" + "key-7241936810"
	t.Setenv("GD2419_ASSERTION_KEY", secret)
	encoded := base64.StdEncoding.EncodeToString([]byte(secret))
	doc := Tape{Version: 2, Target: "demo",
		Script: []Step{{HTTP: &HTTP{Method: "POST", Path: "/", Signing: &signing.Config{Scheme: "stripe", SecretEnv: "GD2419_ASSERTION_KEY"}}}},
		Assertions: []Assertion{
			{Name: encoded, HTTPGet: "/api/state", ExpectStatus: 200},
			{Name: "ordinary check", HTTPGet: "/api/state", ExpectStatus: 200},
		},
	}
	results, err := Run(t.Context(), doc, "")
	if err != nil || len(results) != 2 {
		t.Fatalf("run failed: %v", err)
	}
	if strings.Contains(results[0].Name, encoded) || results[1].Name != "ordinary check" {
		t.Fatal("assertion names exposed an encoded key or hid a safe name")
	}
}

func TestGD2419ScalarJSONAssertionScreensSensitiveHeaders(t *testing.T) {
	failures := CheckAssertionJSON([]byte(`{"nested":{"x-api-key":"actual-value"},"ordinary":"public"}`), map[string]any{
		"nested.x-api-key": "expected-value",
		"max_tokens":       500,
		"ordinary":         "different",
	}, nil)
	text := strings.Join(failures, "\n")
	if len(failures) != 3 || strings.Contains(text, "actual-value") || strings.Contains(text, "expected-value") ||
		!strings.Contains(text, `ordinary: expected "different", got "public"`) ||
		!strings.Contains(text, `max_tokens: expected 500, got <missing>`) {
		t.Fatal("sensitive assertion values leaked or ordinary mismatch was hidden")
	}
}
