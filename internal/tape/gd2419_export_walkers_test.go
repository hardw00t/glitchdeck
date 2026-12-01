package tape

import (
	"net/url"
	"testing"
)

func TestGD2419ExportWalkers(t *testing.T) {
	secret := "synthetic" + "credential"
	badURL := "http://127.0.0.1/callback?token=" + secret
	userinfoURL := "http://user:" + secret + "@127.0.0.1/"
	cases := []struct {
		name, media, body string
		blocked           bool
	}{
		{"form callback", "application/x-www-form-urlencoded", "next=" + url.QueryEscape(badURL), true},
		{"form callback userinfo", "application/x-www-form-urlencoded", "next=" + url.QueryEscape(userinfoURL), true},
		{"form ordinary", "application/x-www-form-urlencoded", "next=" + url.QueryEscape("http://127.0.0.1/callback?page=1"), false},
		{"html textarea", "text/html", `<textarea name="password">` + secret + `</textarea>`, true},
		{"html slash-ended textarea", "text/html", `<textarea name="password" />` + secret + `</textarea>`, true},
		{"html empty textarea", "text/html", `<textarea name="password"></textarea>`, false},
		{"html ordinary textarea", "text/html", `<textarea name="comment">hello</textarea>`, false},
		{"xhtml textarea", "application/xhtml+xml", `<html xmlns="http://www.w3.org/1999/xhtml"><textarea name="password">` + secret + `</textarea></html>`, true},
		{"xhtml empty textarea", "application/xhtml+xml", `<html xmlns="http://www.w3.org/1999/xhtml"><textarea name="password"></textarea></html>`, false},
		{"xhtml self-closing textarea", "application/xhtml+xml", `<html xmlns="http://www.w3.org/1999/xhtml"><textarea name="password" />ordinary</html>`, false},
		{"xhtml link", "application/xhtml+xml", `<html xmlns="http://www.w3.org/1999/xhtml"><a href="` + badURL + `">go</a></html>`, true},
		{"xhtml link userinfo", "application/xhtml+xml", `<html xmlns="http://www.w3.org/1999/xhtml"><a href="` + userinfoURL + `">go</a></html>`, true},
		{"refresh", "text/html", `<meta http-equiv="refresh" content="0; url=` + badURL + `">`, true},
		{"refresh userinfo", "text/html", `<meta http-equiv="refresh" content="0; url=` + userinfoURL + `">`, true},
		{"refresh malformed", "text/html", `<meta http-equiv="refresh" content="soon">`, true},
		{"refresh safe", "text/html", `<meta http-equiv="refresh" content="0; url=/safe">`, false},
		{"xhtml refresh", "application/xhtml+xml", `<html xmlns="http://www.w3.org/1999/xhtml"><meta http-equiv="refresh" content="0; url=` + badURL + `" /></html>`, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, redact := range []bool{false, true} {
				input := Tape{Script: []Step{{HTTP: &HTTP{Body: tc.body, Headers: map[string]string{"Content-Type": tc.media}}}}}
				out, err := PrepareExport(input, redact)
				if tc.blocked && err == nil {
					t.Errorf("redact=%v: unsafe body published: %#v", redact, out)
				} else if !tc.blocked && (err != nil || out.Script[0].HTTP.Body != tc.body) {
					t.Errorf("redact=%v: ordinary body changed or blocked: %v", redact, err)
				}
			}
		})
	}
}
