package tape

import (
	"errors"
	"testing"
)

func TestGD2419Fix2MarkupURLAuthorityScreen(t *testing.T) {
	userinfo := "viewer:" + "synthetic" + "credential@192.0.2.1/"
	for _, tc := range []struct {
		name, body string
		blocked    bool
	}{
		{"srcset second candidate", `<img srcset="/ordinary 1x, https://` + userinfo + ` 2x" />`, true},
		{"imagesrcset without descriptors", `<link imagesrcset="/ordinary, //` + userinfo + `" />`, true},
		{"ping second candidate", `<a ping="/ordinary&#9;https://` + userinfo + `">link</a>`, true},
		{"href boundary space", `<a href="  https://` + userinfo + `  ">link</a>`, true},
		{"href boundary control", `<a href="&#13;//` + userinfo + `&#13;">link</a>`, true},
		{"href boundary form feed", `<a href="&#12;//` + userinfo + `&#12;">link</a>`, true},
		{"ordinary URL candidates", `<img srcset="/a@b.png 1x, /ordinary.png 2x" /><a ping="/next /other" href="  /contact@host  ">link</a>`, false},
	} {
		for _, media := range []string{"text/html", "application/xhtml+xml"} {
			if tc.name == "href boundary form feed" && media == "application/xhtml+xml" {
				continue // XML 1.0 does not allow form feeds.
			}
			t.Run(tc.name+"/"+media, func(t *testing.T) {
				body := `<html xmlns="http://www.w3.org/1999/xhtml"><body>` + tc.body + `</body></html>`
				input := Tape{Script: []Step{{HTTP: &HTTP{Body: body, Headers: map[string]string{"Content-Type": media}}}}}
				for _, redact := range []bool{false, true} {
					out, err := PrepareExport(input, redact)
					if tc.blocked {
						var blocked *ExportBlockedError
						if !errors.As(err, &blocked) || blocked.Kind != "credential_form" {
							t.Errorf("redact=%v: expected a credential form block, got %T", redact, err)
						}
					} else if err != nil || out.Script[0].HTTP.Body != body {
						t.Errorf("redact=%v: ordinary markup changed or blocked: %v", redact, err)
					}
				}
			})
		}
	}
}
