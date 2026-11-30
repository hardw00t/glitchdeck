package tape

import (
	"errors"
	"strings"
	"testing"
)

func TestGD2413CredentialJSONExport(t *testing.T) {
	secret := "fixture-" + "opaque"
	tests := []struct{ name, media, body string }{
		{"decoded and nested", "application/problem+json", `{"records":[{"pa\u0073sword":"` + secret + `"}]}`},
		{"undeclared", "", `[{"device_code":"` + secret + `"}]`},
		{"duplicate member", "application/json", `{"token":"` + secret + `","token":""}`},
		{"nested name and object value", "application/json", `{"data[auth][client_secret]":{"entry":"` + secret + `"}}`},
		{"non-string scalar", "application/json", `{"token":1234}`},
		{"ndjson", "application/x-ndjson", "{\"note\":\"ordinary\"}\n{\"password\":\"" + secret + "\"}\n"},
		{"json sequence", "application/json-seq", "\x1e{\"note\":\"ordinary\"}\n\x1e{\"password\":\"" + secret + "\"}\n"},
		{"sse event", "text/event-stream", "data: {\"password\":\n" + "data: \"" + secret + "\"}\n\n"},
		{"sse at eof", "text/event-stream", "data: {\"password\":\"" + secret + "\"}"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			for _, redact := range []bool{false, true} {
				_, _, err := scanBodyText(tc.body, tc.media, "$.body", redact)
				var blocked *ExportBlockedError
				if !errors.As(err, &blocked) || blocked.Kind != "credential_form" || blocked.Field != "$.body" || strings.Contains(err.Error(), secret) {
					t.Errorf("redact=%t: expected a content-free credential block; got %v", redact, err)
				}
			}
		})
	}
	body := `{"note":"password","password":"","token":null,"assertion":[],"secret":{},"device_codes":["ordinary"]}`
	got, changed, err := scanBodyText(body, "application/json", "$.body", true)
	if err != nil || changed || got != body {
		t.Fatalf("ordinary and empty fields should be preserved: %v", err)
	}
}

func TestGD2413CredentialFormExport(t *testing.T) {
	secret := "fixture-" + "opaque"
	for _, tc := range []struct{ media, body string }{
		{"application/x-www-form-urlencoded", "user%5Bpassword%5D=" + secret},
		{"application/x-www-form-urlencoded", "device_code=" + secret},
		{"multipart/form-data; boundary=boundary", "--boundary\r\nContent-Disposition: form-data; name=\"data[auth][client_secret]\"\r\n\r\n" + secret + "\r\n--boundary--\r\n"},
	} {
		_, _, err := scanBodyText(tc.body, tc.media, "$.body", false)
		var blocked *ExportBlockedError
		if !errors.As(err, &blocked) || blocked.Kind != "credential_form" {
			t.Errorf("%s: expected credential block; got %v", tc.media, err)
		}
	}
}
