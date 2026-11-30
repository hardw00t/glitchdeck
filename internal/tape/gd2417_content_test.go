package tape

import (
	"encoding/base64"
	"net/url"
	"testing"
)

func TestGD2417ParseCredentialHeaderExport(t *testing.T) {
	credential := "opaque" + "-master-value"
	for _, name := range []string{"X-Parse-Master-Key", "x-PARSE-Read-Only-Master-Key"} {
		input := Tape{Script: []Step{{HTTP: &HTTP{Headers: map[string]string{name: credential}}}}}
		if _, err := PrepareExport(input, false); err == nil {
			t.Errorf("export accepted %s", name)
		}
	}
}

func TestGD2417UntypedFormCredentials(t *testing.T) {
	credential := "opaque" + "-form-value"
	for _, tc := range []struct {
		body    string
		blocked bool
	}{
		{"message=hello\npassword=" + credential, true},
		{"name=hello&access%5Ftoken=" + credential, true},
		{"payload=" + url.QueryEscape(`{"password":"`+credential+`"}`), true},
		{"name=hello&token=", false},
		{"message=hello\nstatus=ready", false},
		{"progress=100%; done", false},
		{`{"message":"status=100%; done"}`, false},
		{"name=hello&code%5Fverifier=" + credential, true},
		{"message=" + url.QueryEscape("Authorization: Bearer "+credential), true},
	} {
		for _, redact := range []bool{false, true} {
			input := Tape{Script: []Step{{HTTP: &HTTP{Method: "POST", Path: "/", Body: tc.body}}}}
			_, err := PrepareExport(input, redact)
			if (err != nil) != tc.blocked {
				t.Errorf("body %q redact=%v: blocked=%v, error=%v", tc.body, redact, tc.blocked, err)
			}
		}
	}
}

func TestGD2417HTMLInputCredentialPairing(t *testing.T) {
	credential := "opaque" + "-input-value"
	for _, tc := range []struct {
		body, media string
		blocked     bool
	}{
		{`<input type="hidden" name="password" value="` + credential + `">`, "text/html", true},
		{`<input value="` + credential + `" type="hidden" NAME="access&#95;token">`, "text/html", true},
		{`<input xmlns="http://www.w3.org/1999/xhtml" value="` + credential + `" name="access_token"/>`, "application/xhtml+xml", true},
		{`<input name="password" value="">`, "text/html", false},
		{`<input name="username" value="ordinary">`, "text/html", false},
		{`<input name="password"><input value="ordinary">`, "text/html", false},
		{`<div name="password" value="ordinary"></div>`, "text/html", false},
	} {
		for _, redact := range []bool{false, true} {
			input := Tape{Cassettes: []Cassette{{Response: CassetteResponse{
				Headers: map[string]string{"Content-Type": tc.media}, Body: tc.body,
			}}}}
			_, err := PrepareExport(input, redact)
			if (err != nil) != tc.blocked {
				t.Errorf("body %q redact=%v: blocked=%v, error=%v", tc.body, redact, tc.blocked, err)
			}
		}
	}
}

func TestGD2417BearerAuthorizationBody(t *testing.T) {
	credential := "opaque" + "-credential-value"
	for _, body := range []string{
		"Authorization: Bearer " + credential,
		"Authorization&#58; Bearer " + credential,
		"Authorization%3A%20Bearer%20" + credential,
		`"Authorization\u003a Bearer ` + credential + `"`,
		base64.StdEncoding.EncodeToString([]byte("Authorization: Bearer " + credential)),
	} {
		for _, redact := range []bool{false, true} {
			input := Tape{Script: []Step{{HTTP: &HTTP{
				Method: "POST", Path: "/", Headers: map[string]string{"Content-Type": "text/plain"}, Body: body,
			}}}}
			if _, err := PrepareExport(input, redact); err == nil {
				t.Errorf("bearer body was allowed (redact=%v)", redact)
			}
		}
	}
	if _, _, err := scanBodyText("Authorization: Basic", "text/plain", "$.body", false); err != nil {
		t.Errorf("ordinary text blocked: %v", err)
	}
}
