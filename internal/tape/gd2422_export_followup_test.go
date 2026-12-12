package tape

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func TestGD2422XMLCredentialMemberNames(t *testing.T) {
	secret := strings.Join([]string{"opaque", "fixture", "pat"}, "-")
	gd2422CheckBody(t, "application/xml", `<tsRequest><credentials personalAccessTokenSecret="`+secret+`"/></tsRequest>`, true)
	gd2422CheckBody(t, "application/xml", `<entry name="ordinary" personalAccessTokenSecret=""/>`, false)
}

func TestGD2422EmbeddedBase64XMLCredentials(t *testing.T) {
	secret := strings.Join([]string{"opaque", "fixture", "password"}, "-")
	envelope := func(xml string) string {
		return `{"envelope":"` + base64.StdEncoding.EncodeToString([]byte(xml)) + `"}`
	}
	gd2422CheckBody(t, "application/json", envelope(`<?xml version="1.0"?><login password="`+secret+`"/>`), true)
	gd2422CheckBody(t, "application/json", envelope(`<entry name="ordinary"/>`), false)
}

func TestGD2422RecordedWSXMLCredentials(t *testing.T) {
	secret := strings.Join([]string{"opaque", "fixture", "password"}, "-")
	for _, redact := range []bool{false, true} {
		input := Tape{Script: []Step{{WS: &WS{Path: "/ws", Messages: []string{`<login password="` + secret + `"/>`}}}}}
		_, err := PrepareExport(input, redact)
		gd2422ExpectCredentialBlock(t, err)
		ordinary := `<entry name="ordinary" password=""/>`
		input.Script[0].WS.Messages[0] = ordinary
		out, err := PrepareExport(input, redact)
		if err != nil || out.Script[0].WS.Messages[0] != ordinary {
			t.Errorf("ordinary WS text changed: %v", err)
		}
	}
}

func TestGD2422AKPPrivateJWK(t *testing.T) {
	secret := strings.Join([]string{"opaque", "fixture", "key"}, "-")
	for _, key := range []string{`{"kty":"AKP","priv":"` + secret + `","pub":"fixture"}`, `{"priv":"` + secret + `","kty":"AKP"}`} {
		gd2422CheckBody(t, "application/jwk+json", key, true)
	}
	gd2422CheckBody(t, "application/jwk+json", `{"kty":"AKP","pub":"fixture"}`, false)
	gd2422CheckBody(t, "application/json", `{"kty":"custom","priv":"ordinary"}`, false)
}

func TestGD2422StructuredJWKAssertionExport(t *testing.T) {
	secret := strings.Join([]string{"opaque", "fixture", "key"}, "-")
	for _, redact := range []bool{false, true} {
		input := Tape{Assertions: []Assertion{{JSONEq: map[string]any{
			"envelope": []any{map[string]any{"jwk": map[string]any{"kty": "oct", "k": secret}}},
		}}}}
		_, err := PrepareExport(input, redact)
		gd2422ExpectCredentialBlock(t, err)
		input.Assertions[0].JSONEq = map[string]any{"jwk": map[string]any{"kty": "AKP", "pub": "fixture"}, "kty": "oct", "k": "ordinary expectation"}
		out, err := PrepareExport(input, redact)
		if err != nil || out.Assertions[0].JSONEq["jwk"].(map[string]any)["pub"] != "fixture" || out.Assertions[0].JSONEq["k"] != "ordinary expectation" {
			t.Errorf("public JWK or independent assertions changed: %v", err)
		}
	}
}

func TestGD2422DottedJWKAssertionMismatch(t *testing.T) {
	actual := strings.Join([]string{"opaque", "actual", "key"}, "-")
	want := strings.Join([]string{"opaque", "expected", "key"}, "-")
	body := []byte(`{"jwk":{"kty":"oct","k":"` + actual + `"},"ordinary":{"k":"value"}}`)
	expected := map[string]any{"jwk.k": want, "ordinary.k": "different"}
	failures := CheckAssertionJSON(body, expected, nil)
	if len(failures) != 2 || failures[0] != "jwk.k: expected REDACTED, got REDACTED" || failures[1] != `ordinary.k: expected "different", got "value"` {
		t.Error("credential mismatch values leaked or ordinary mismatch values changed")
	}
}

func gd2422ExpectCredentialBlock(t *testing.T, err error) {
	t.Helper()
	var blocked *ExportBlockedError
	if !errors.As(err, &blocked) || blocked.Kind != "credential_form" {
		t.Errorf("expected a credential block, got %v", err)
	}
}
