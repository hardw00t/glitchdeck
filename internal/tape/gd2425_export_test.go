package tape

import (
	"errors"
	"net/url"
	"testing"
)

func TestGD2425DottedFormExport(t *testing.T) {
	secret := "opaque fixture " + "phrase"
	for _, tc := range []struct{ media, body string }{
		{"application/x-www-form-urlencoded", "credentials%2Epassword=" + url.QueryEscape(secret)},
		{"multipart/form-data; boundary=x", "--x\r\nContent-Disposition: form-data; name=\"user.password\"\r\n\r\n" + secret + "\r\n--x--\r\n"},
	} {
		t.Run(tc.media, func(t *testing.T) {
			in := Tape{Script: []Step{{HTTP: &HTTP{Headers: map[string]string{"Content-Type": tc.media}, Body: tc.body}}}}
			for _, redact := range []bool{false, true} {
				var blocked *ExportBlockedError
				if _, err := PrepareExport(in, redact); !errors.As(err, &blocked) || blocked.Kind != "credential_form" {
					t.Errorf("credential field not blocked (redact=%v): %v", redact, err)
				}
			}
		})
	}
}

func TestGD2425CSVResponseExport(t *testing.T) {
	secret := "opaque fixture " + "phrase"
	for _, tc := range []struct{ name, body, blocked string }{
		{"password", "user,password\r\nfixture," + secret + "\r\n", "credential_form"},
		{"quoted and later row", "\ufeffuser,\"Credentials.Password\",note\r\nfixture,,\"first, line\"\r\nfixture,\"" + secret + "\nx\",ordinary\r\n", "credential_form"},
		{"duplicate header", "password,password\n," + secret + "\n", "credential_form"},
		{"malformed row", "user,password\nfixture,\"" + secret, "unsupported_encoding"},
		{"ordinary columns", "user,password_hint\nfixture,\"a,b\"\n", ""},
		{"empty credential column", "user,password\nfixture,\"\"\n", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := Tape{Cassettes: []Cassette{{Response: CassetteResponse{Headers: map[string]string{"Content-Type": "text/csv; charset=utf-8"}, Body: tc.body}}}}
			for _, redact := range []bool{false, true} {
				out, err := PrepareExport(in, redact)
				if tc.blocked != "" {
					var blocked *ExportBlockedError
					if !errors.As(err, &blocked) || blocked.Kind != tc.blocked {
						t.Errorf("wanted %s (redact=%v): %v", tc.blocked, redact, err)
					}
				} else if err != nil || out.Cassettes[0].Response.Body != tc.body {
					t.Errorf("ordinary CSV changed (redact=%v): %v", redact, err)
				}
			}
		})
	}
}

func TestGD2425CSVScanBudget(t *testing.T) {
	body := "user,password\nfixture," + "opaque fixture " + "phrase\n"
	budget := scanBudget{remaining: len(body) - 1}
	var blocked *ExportBlockedError
	if err := checkStructuredTextCredentials("text/csv", body, "$.body", &budget); !errors.As(err, &blocked) || blocked.Kind != "unsupported_encoding" {
		t.Errorf("CSV exceeding budget not withheld: %v", err)
	}
}
