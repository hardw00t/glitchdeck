package tape

import (
	"errors"
	"strings"
	"testing"
)

func TestGD2412FormExportFollowup(t *testing.T) {
	secret := "fixture-" + "opaque"
	multipart := func(name, value string) string {
		return "--boundary\r\nContent-Disposition: form-data; name=\"" + name + "\"\r\n\r\n" + value + "\r\n--boundary--\r\n"
	}
	const multi = "multipart/form-data; boundary=boundary"
	const form = "application/x-www-form-urlencoded"
	for _, tc := range []struct{ name, media, body, kind string }{
		{"multipart password", multi, multipart("PassWord", secret), "credential_form"},
		{"multipart empty", multi, multipart("password", ""), ""},
		{"multipart ordinary", multi, multipart("note", "keep"), ""},
		{"plain password", "text/plain; charset=UTF-8", "user=alice\r\nPASSWORD=" + secret + "\r\n", "credential_form"},
		{"plain ordinary", "text/plain", "password=\r\nnot a password=example\r\n", ""},
		{"client assertion", form, "client_assertion=" + secret, "credential_form"},
		{"jwt bearer assertion", form, "assertion=" + secret, "credential_form"},
		{"subject token", form, "subject_token=" + secret, "credential_form"},
		{"actor token", form, "actor_token=" + secret, "credential_form"},
		{"literal semicolon", form, "note=value;client_secret=" + secret, "unsupported_encoding"},
		{"escaped semicolon", form, "note=a%3Bb", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, redact := range []bool{false, true} {
				in := Tape{Script: []Step{{HTTP: &HTTP{Body: tc.body, Headers: map[string]string{"Content-Type": tc.media}}}}}
				out, err := PrepareExport(in, redact)
				if tc.kind == "" {
					if err != nil || out.Script[0].HTTP.Body != tc.body {
						t.Fatalf("ordinary body was not preserved: %v", err)
					}
					continue
				}
				var blocked *ExportBlockedError
				if !errors.As(err, &blocked) || blocked.Kind != tc.kind || strings.Contains(err.Error(), secret) {
					t.Errorf("redact=%t: expected content-free %s block", redact, tc.kind)
				}
			}
		})
	}
}
