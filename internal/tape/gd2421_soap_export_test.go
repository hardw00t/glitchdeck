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
		{"qualified digest type", `<alt:Password alt:Type="` + profile + `PasswordDigest">` + secret + `</alt:Password>`, true},
		{"unrecognized digest type", `<alt:Password Type="urn:fixture#PasswordDigest">` + secret + `</alt:Password>`, true},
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

func TestGD2421SOAPExportMediaAndIncompleteXML(t *testing.T) {
	const ns = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"
	const open = `<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:w="` + ns + `">`
	secret := "soap-" + "fixture-password"
	credential := open + `<w:Password>` + secret + `</w:Password></s:Envelope>`
	ordinary := open + `<s:Body>ordinary</s:Body></s:Envelope>`
	for _, tc := range []struct {
		name, media, body, blocked string
	}{
		{"no content type", "", credential, "credential_form"},
		{"text plain", "text/plain", credential, "credential_form"},
		{"text html", "text/html", credential, "credential_form"},
		{"xml 1.1", "application/xml", `<?xml version="1.1"?>` + credential, "unscannable_markup"},
		{"truncated XML", "application/xml", open, "unscannable_markup"},
		{"truncated untyped SOAP", "", open, "unscannable_markup"},
		{"ordinary XML", "application/xml", `<root>ordinary</root>`, ""},
		{"ordinary SOAP typed", "application/soap+xml", ordinary, ""},
		{"ordinary SOAP untyped", "", ordinary, ""},
		{"ordinary SOAP text plain", "text/plain", ordinary, ""},
		{"ordinary HTML", "text/html", `<p>ordinary<br>text`, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			response := &HTTP{Body: tc.body}
			if tc.media != "" {
				response.Headers = map[string]string{"Content-Type": tc.media}
			}
			input := Tape{Script: []Step{{HTTP: response}}}
			for _, redact := range []bool{false, true} {
				out, err := PrepareExport(input, redact)
				if tc.blocked != "" {
					var blocked *ExportBlockedError
					if !errors.As(err, &blocked) || blocked.Kind != tc.blocked {
						t.Errorf("redact=%v: expected %s, got %v", redact, tc.blocked, err)
					}
				} else if err != nil || out.Script[0].HTTP.Body != tc.body {
					t.Errorf("redact=%v: ordinary markup changed or was blocked: %v", redact, err)
				}
			}
		})
	}
}
