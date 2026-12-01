package tape

import (
	"encoding/base64"
	"testing"
)

func TestGD2418BodyCredentialScreening(t *testing.T) {
	cases := []struct {
		id, media, body string
		blocked         bool
	}{
		{"TT5-xml", "application/xml", `<h:input xmlns:h="http://www.w3.org/1999/xhtml" name="token" value="opaque"/>`, true},
		{"TT5-text-xml", "text/xml", `<h:input xmlns:h="http://www.w3.org/1999/xhtml" name="token" value="opaque"/>`, true},
		{"TT5-custom", "application/example+xml", `<h:input xmlns:h="http://www.w3.org/1999/xhtml" name="token" value="opaque"/>`, true},
		{"TT6-html", "application/json", `{"form":"` + base64.StdEncoding.EncodeToString([]byte(`<form><input name="account" type="password" value="`+"op"+`aque"></form>`)) + `"}`, true},
		{"TT6-form", "text/plain", base64.StdEncoding.EncodeToString([]byte(`user=alice&token=` + "op" + `aque`)), true},
		{"TT7", "", `user=alice;token=opaque`, true},
		{"TT7-prose", "", `a normal sentence; no secrets here`, false},
		{"TT7-declared", "application/x-www-form-urlencoded", `user=alice;token=opaque`, true},
		{"SS3-query", "text/html", `<a href="/path?x=1&amp;token=opaque">link</a>`, true},
		{"SS3-fragment", "text/html", `<a href="/path#token=opaque">link</a>`, true},
		{"SS3-clean", "text/html", `<a href="/path?x=1&amp;y=2">link</a>`, false},
		{"SS4-html", "text/html", `<input type="PASSWORD" value="opaque">`, true},
		{"SS4-xhtml", "application/xhtml+xml", `<input xmlns="http://www.w3.org/1999/xhtml" type="password" value="opaque"/>`, true},
		{"SS4-empty", "text/html", `<input type="password" value="">`, false},
		{"SS5", "text/html", `<script type="application/ld+json">{"token":"opaque"}</script>`, true},
		{"SS5-clean", "text/html", `<script type="application/json">{"message":"hello"}</script>`, false},
		{"SS6", "", "{\"message\":\"hello\"}\n{\"token\":\"opaque\"}\n", true},
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			for _, redact := range []bool{false, true} {
				_, _, err := scanBody(tc.body, false, "", tc.media, "", "$.body", redact)
				if (err != nil) != tc.blocked {
					t.Errorf("redact=%v blocked=%v err=%v", redact, tc.blocked, err)
				}
			}
		})
	}
}
