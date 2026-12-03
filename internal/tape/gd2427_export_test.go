package tape

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func TestGD2427EncodedHTTPXMLCredentialText(t *testing.T) {
	secret := "opaque-" + "fixture"
	prefixed := `<s:Password xmlns:s="` + wsSecurityNamespace + `"`
	for _, element := range []string{"<password>" + secret + "</password>", prefixed + ">" + secret + "</s:Password>"} {
		body := "<root>" + element + "</root>"
		for _, text := range []string{body, base64.StdEncoding.EncodeToString([]byte(body))} {
			input := Tape{Script: []Step{{HTTP: &HTTP{Body: text}}}}
			_, err := PrepareExport(input, false)
			var blocked *ExportBlockedError
			if !errors.As(err, &blocked) || blocked.Kind != "credential_form" {
				t.Errorf("expected XML element text block, got %v", err)
			}
		}
	}
	for _, xml := range []string{
		"<root><label>ordinary fixture</label></root>",
		prefixed + ` Type="PasswordDigest">ordinary fixture</s:Password>`,
	} {
		body := base64.StdEncoding.EncodeToString([]byte(xml))
		out, err := PrepareExport(Tape{Script: []Step{{HTTP: &HTTP{Body: body}}}}, false)
		if err != nil || out.Script[0].HTTP.Body != body {
			t.Fatalf("ordinary encoded XML changed: %v", err)
		}
	}
}

func TestGD2427PartialJSONExport(t *testing.T) {
	value := `"opaque-` + `fixture"`
	part := "--fixture\r\nContent-Type: application/json\r\n\r\n" + value + "\r\n--fixture--\r\n"
	for name, response := range map[string]CassetteResponse{
		"status":     {Status: 206, Headers: map[string]string{"Content-Type": "application/json"}, Body: value},
		"header":     {Status: 200, Headers: map[string]string{"Content-Type": "application/problem+json", "Content-Range": "bytes 12-27/36"}, Body: value},
		"untyped":    {Status: 206, Body: value},
		"byteranges": {Status: 206, Headers: map[string]string{"Content-Type": "multipart/byteranges; boundary=fixture"}, Body: part},
		"part-range": {Status: 200, Headers: map[string]string{"Content-Type": "multipart/mixed; boundary=fixture"}, Body: strings.Replace(part, "\r\n\r\n", "\r\nContent-Range: bytes 12-27/36\r\n\r\n", 1)},
	} {
		t.Run(name, func(t *testing.T) {
			input := Tape{Cassettes: []Cassette{{Response: response}}}
			for _, redact := range []bool{false, true} {
				_, err := PrepareExport(input, redact)
				var blocked *ExportBlockedError
				if !errors.As(err, &blocked) || blocked.Kind != "unsupported_encoding" {
					t.Errorf("expected partial JSON block with redact=%t, got %v", redact, err)
				}
			}
		})
	}
	body := `{"label":"ordinary"}`
	out, err := PrepareExport(Tape{Cassettes: []Cassette{{Response: CassetteResponse{Status: 200, Headers: map[string]string{"Content-Type": "application/json"}, Body: body}}}}, false)
	if err != nil || out.Cassettes[0].Response.Body != body {
		t.Fatalf("complete ordinary JSON changed: %v", err)
	}
}

func TestGD2427GoogleOAuthExport(t *testing.T) {
	credential := "ya" + "29." + strings.Repeat("f_0-", 12)
	input := Tape{Script: []Step{{HTTP: &HTTP{Body: credential}}}}
	if _, err := PrepareExport(input, false); err == nil {
		t.Fatal("Google OAuth access token survived export screening")
	}
}
