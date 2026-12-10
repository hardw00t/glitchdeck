package tape

import (
	"errors"
	"strings"
	"testing"
)

func TestGD2422CredentialBodies(t *testing.T) {
	secret := strings.Join([]string{"opaque", "fixture"}, "-")
	for _, tc := range []struct {
		name, media, body string
		blocked           bool
	}{
		{"tableau request", "application/xml", `<tsRequest><credentials name="fixture" password="` + secret + `"/></tsRequest>`, true},
		{"tableau response", "application/xml", `<tsResponse xmlns="urn:tableau"><credentials token="` + secret + `"/></tsResponse>`, true},
		{"ordinary XML", "application/xml", `<entry label="ordinary" token=""/>`, false},
		{"oct JWK", "application/jwk+json", `{"k":"` + secret + `","kty":"oct"}`, true},
		{"public JWKS", "application/jwk-set+json", `{"keys":[{"kty":"RSA","n":"fixture","e":"AQAB"},{"kty":"EC","crv":"P-256","x":"fixture","y":"fixture"}]}`, false},
		{"unrelated JSON", "application/json", `{"d":"ordinary","k":"ordinary","kty":null}`, false},
		{"unrelated sibling", "application/json", `[{"kty":"RSA","n":"fixture"},{"d":"ordinary"}]`, false},
		{"wordpress form", "application/x-www-form-urlencoded", "log=fixture&pwd=" + secret, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			gd2422CheckBody(t, tc.media, tc.body, tc.blocked)
		})
	}
	for _, parameter := range []string{"d", "p", "q", "dp", "dq", "qi", "oth"} {
		t.Run(parameter, func(t *testing.T) {
			gd2422CheckBody(t, "application/jwk-set+json", `{"keys":[{"kty":"RSA","`+parameter+`":"`+secret+`"}]}`, true)
		})
	}
}

func gd2422CheckBody(t *testing.T, media, body string, blocked bool) {
	t.Helper()
	for _, redact := range []bool{false, true} {
		got, changed, err := scanBodyText(body, media, "$.body", redact)
		if blocked {
			var result *ExportBlockedError
			if !errors.As(err, &result) || result.Kind != "credential_form" || result.Field != "$.body" {
				t.Errorf("redact=%t: expected a credential block, got %v", redact, err)
			}
		} else if err != nil || changed || got != body {
			t.Errorf("redact=%t: ordinary body was not preserved: %v", redact, err)
		}
	}
}

func TestGD2422CredentialHeaderExport(t *testing.T) {
	secret := strings.Join([]string{"opaque", "fixture"}, "-")
	for _, name := range []string{"X-Hasura-Access-Key", "Cf-Access-Jwt-Assertion"} {
		in := Tape{Script: []Step{{HTTP: &HTTP{Headers: map[string]string{name: secret, "Accept": "application/json"}}}}}
		if _, err := PrepareExport(in, false); err == nil {
			t.Errorf("unredacted export accepted %s", name)
		}
		out, err := PrepareExport(in, true)
		if err != nil {
			t.Fatal(err)
		}
		if headers := out.Script[0].HTTP.Headers; headers[name] != "REDACTED" || headers["Accept"] != "application/json" {
			t.Errorf("export failed to redact %s or altered Accept", name)
		}
	}
}
