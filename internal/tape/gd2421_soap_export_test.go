package tape

import (
	"errors"
	"testing"
)

func TestGD2421SOAPPasswordExport(t *testing.T) {
	const ns = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
	const profile = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#"
	secret := "soap-" + "fixture-password"
	for _, tc := range []struct {
		name, element string
		blocked       bool
	}{
		{"prefixed", `<alt:Password>` + secret + `</alt:Password>`, true},
		{"default namespace", `<Password xmlns="` + ns + `">` + secret + `</Password>`, true},
		{"password text type", `<Password Type="` + profile + `PasswordText"><![CDATA[` + secret + `]]></Password>`, true},
		{"nested text", `<alt:Password><value>` + secret + `</value></alt:Password>`, true},
		{"password text with digest type", `<alt:Password Type="PasswordDigest" alt:Type="PasswordText">` + secret + `</alt:Password>`, true},
		{"empty", `<alt:Password Type="PasswordText"/>`, false},
		{"whitespace password", `<alt:Password> </alt:Password>`, true},
		{"digest", `<alt:Password Type="` + profile + `PasswordDigest">` + secret + `</alt:Password>`, false},
		{"unrelated password element", `<Password>` + secret + `</Password>`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:alt="` + ns + `"><s:Header>` + tc.element + `</s:Header><s:Body>ordinary</s:Body></s:Envelope>`
			input := Tape{Script: []Step{{HTTP: &HTTP{Body: body, Headers: map[string]string{"Content-Type": "application/soap+xml; charset=utf-8"}}}}}
			for _, redact := range []bool{false, true} {
				out, err := PrepareExport(input, redact)
				if tc.blocked {
					var blocked *ExportBlockedError
					if !errors.As(err, &blocked) || blocked.Kind != "credential_form" {
						t.Errorf("redact=%v: expected a credential export block, got %v", redact, err)
					}
				} else if err != nil || out.Script[0].HTTP.Body != body {
					t.Errorf("redact=%v: ordinary XML changed or was blocked: %v", redact, err)
				}
			}
		})
	}
}
