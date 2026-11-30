package tape

import (
	"encoding/base64"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

func TestGD2416FormValuesScreenJSONMembers(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		blocked     bool
	}{
		{"nested", `{"outer":[{"password":"opaque"}]}`, true},
		{"literal marker", `{"token":"REDACTED"}`, true},
		{"empty credential", `{"token":""}`, false},
		{"ordinary JSON", `{"message":"hello"}`, false},
		{"ordinary text", "hello", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := "payload=" + url.QueryEscape(tc.value)
			for _, redact := range []bool{false, true} {
				_, _, err := scanBody(body, false, "", "application/x-www-form-urlencoded", "", "$.body", redact)
				var blocked *ExportBlockedError
				if tc.blocked {
					if !errors.As(err, &blocked) || blocked.Kind != "credential_form" {
						t.Errorf("redact=%v: expected credential_form, got %v", redact, err)
					}
				} else if err != nil {
					t.Errorf("redact=%v: unexpected error: %v", redact, err)
				}
			}
		})
	}
}

func TestGD2416MalformedFormEscapesCannotHideJSONCredentials(t *testing.T) {
	body := `payload={"token":"` + ("fixture%" + "value") + `"}`
	if _, _, err := scanBodyText(body, "application/x-www-form-urlencoded", "$.body", false); err == nil {
		t.Fatal("malformed escape hid a JSON credential")
	}
}

func TestGD2416FormGeneratedJSONMarker(t *testing.T) {
	body := "payload=" + url.QueryEscape(`{"token":"REDACTED"}`)
	budget := &scanBudget{remaining: 64 << 20, generatedMarkers: true}
	class := exportBodyClass{text: body, media: "application/x-www-form-urlencoded"}
	if _, _, err := scanClassifiedBody(class, body, "$.body", false, 0, budget); err != nil {
		t.Fatalf("generated marker blocked: %v", err)
	}
}

func TestGD2416FormJSONBudget(t *testing.T) {
	body := "payload=" + url.QueryEscape(`{"token":"opaque"}`)
	budget := &scanBudget{remaining: 8}
	class := exportBodyClass{text: body, media: "application/x-www-form-urlencoded"}
	_, _, err := scanClassifiedBody(class, body, "$.body", false, 0, budget)
	var blocked *ExportBlockedError
	if !errors.As(err, &blocked) || blocked.Kind != "unsupported_encoding" {
		t.Fatalf("expected bounded scan failure, got %v", err)
	}
}

func TestGD2416SensitiveLabelScreensEncodedCredentials(t *testing.T) {
	secret := "gh" + "p_" + strings.Repeat("A1b2C3d4E5", 3) + "f6G7h8"
	for _, label := range []string{secret, base64.StdEncoding.EncodeToString([]byte(secret)), secret[:3] + "%5F" + secret[4:]} {
		if !SensitiveLabel(nil, label) {
			t.Error("credential label was not screened")
		}
	}
	registry := &signing.Sensitive{}
	t.Setenv("GD2416_LABEL_SECRET", "opaque-"+"credential-value")
	(signing.Config{SecretEnv: "GD2416_LABEL_SECRET"}).ObserveSecret(registry)
	if !SensitiveLabel(registry, base64.StdEncoding.EncodeToString([]byte("opaque-"+"credential-value"))) {
		t.Error("encoded registered secret label was not screened")
	}
	for _, label := range []string{"stream-reset", "stripe-limit", "checkout-500", "duplicate", "rate-limit"} {
		if SensitiveLabel(nil, label) {
			t.Errorf("ordinary label %q was screened", label)
		}
	}
}
