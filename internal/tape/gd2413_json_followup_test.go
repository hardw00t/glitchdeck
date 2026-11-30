package tape

import (
	"encoding/base64"
	"errors"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

func TestGD2413DeclaredJSONRequiresCompleteDocument(t *testing.T) {
	secret := "fixture-" + "opaque"
	for _, media := range []string{"application/json", "application/problem+json"} {
		for _, body := range []string{`{"password":"` + secret + `"} trailing`, `{"password":"` + secret + `"`, `{} {"password":"` + secret + `"}`} {
			for _, redact := range []bool{false, true} {
				got, _, err := scanBodyText(body, media, "body", redact)
				if err == nil && got == body {
					t.Errorf("%s redact=%t accepted malformed JSON", media, redact)
				}
			}
		}
	}
}

func TestGD2413Base64JSONCredential(t *testing.T) {
	secret := "fixture-" + "opaque"
	for _, body := range []string{`{"password":"` + secret + `"}`, `{"token":"` + secret + `","token":""}`, `[{"pa\u0073sword":42}]`} {
		encoded := base64.StdEncoding.EncodeToString([]byte(body))
		budget := scanBudget{remaining: 1 << 20}
		var blocked *ExportBlockedError
		if err := budget.checkSigningBase64(encoded, "body", 0); !errors.As(err, &blocked) || blocked.Kind != "credential_form" {
			t.Errorf("encoded JSON was not blocked: %v", err)
		}
	}
}

func TestGD2413SharedJSONCredentialScanner(t *testing.T) {
	for _, tc := range []struct {
		body string
		want bool
	}{
		{`{"token":"fixture-` + `opaque","token":""}`, true},
		{`{"outer":[{"pa\u0073sword":false}]}`, true},
		{`{"token":[],"password":{},"secret":null,"key":""}`, false},
		{`{"token":"REDACTED","secret":"fixture-` + `opaque"}`, true},
		{`{"token":"REDACTED"}`, false},
	} {
		got := signing.HasJSONCredential(tc.body, func(s string) bool { return s == "REDACTED" })
		if got != tc.want {
			t.Errorf("HasJSONCredential(%s) = %v, want %v", tc.body, got, tc.want)
		}
	}
	if !signing.HasJSONCredential(`{"token":"REDACTED"}`, nil) {
		t.Error("nil allow must not accept a marker")
	}
}
