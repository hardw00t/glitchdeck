package signing

import (
	"net/url"
	"strings"
	"testing"
)

func TestGD2418SensitiveHeaders(t *testing.T) {
	for _, name := range []string{"Es-Secondary-Authorization", "X-Ms-Copy-Source-Authorization"} {
		if !SensitiveHeader(name) {
			t.Errorf("credential header %q is not sensitive", name)
		}
	}
}

func TestGD2418SensitiveQueryNames(t *testing.T) {
	for _, name := range []string{"accessToken", "SAMLart", "session[AccessToken]"} {
		if got := RedactQuery("/callback?" + name + "=opaque"); got != "/callback?"+name+"=REDACTED" {
			t.Errorf("credential field was not redacted: %s", got)
		}
	}
}

func TestGD2418NestedCredentialURLs(t *testing.T) {
	for _, tc := range []struct {
		value  string
		redact bool
	}{
		{"https://192.0.2.1/return?access_token=opaque", true},
		{"/return?token=opaque", true},
		{"return?token=opaque", true},
		{"/return?next=" + url.QueryEscape("/inner?token=opaque"), true},
		{"https://192.0.2.1/return#token=opaque", true},
		{"https://192.0.2.1/return;jsessionid=" + "op" + "aque", true},
		{"https://192.0.2.1/return;view=two", false},
		{"/return?page=two", false},
		{"/return?page=" + strings.Repeat("a", 9000), true},
		{"token=opaque", false},
	} {
		raw := "/login?return_to=" + url.QueryEscape(tc.value) + "&page=two"
		want := raw
		if tc.redact {
			want = "/login?return_to=REDACTED&page=two"
		}
		if got := RedactURL(raw); got != want {
			t.Errorf("nested URL of length %d: want redaction %v", len(tc.value), tc.redact)
		}
	}
}

func TestGD2418NestedURLLimitsAndRelativeReferences(t *testing.T) {
	secret := "opaque-" + "fixture"
	deep := "/callback?access_token=" + secret
	for range 3 {
		deep = "/redirect?next=" + url.QueryEscape(deep)
	}
	for _, value := range []string{
		deep,
		"/" + strings.Repeat("a", 8192) + "?access_token=" + secret,
		"?access_token=" + secret,
		"#access_token=" + secret,
		"callback#access_token=" + secret,
		"callback;jsessionid=" + secret,
	} {
		raw := "/start?next=" + url.QueryEscape(value) + "&keep=yes"
		if got := RedactQuery(raw); got != "/start?next=REDACTED&keep=yes" {
			t.Errorf("nested reference of length %d was not redacted", len(value))
		}
	}
	for _, value := range []string{"note+with+spaces", "", url.QueryEscape("#page=2"), url.QueryEscape("?page=2")} {
		raw := "/start?next=" + value
		if got := RedactURL(raw); got != raw {
			t.Errorf("ordinary value changed: %q", got)
		}
	}
}

func TestGD2418ProviderTokenPatterns(t *testing.T) {
	for _, parts := range [][2]string{{"gl", "pat"}, {"xo", "xb"}, {"xo", "xp"}, {"xo", "xa"}, {"xa", "pp"}, {"xo", "xs"}} {
		token := strings.Join([]string{parts[0] + parts[1], "1234567890abcdefghij"}, "-")
		matched := false
		for _, pattern := range CredentialPatterns {
			matched = matched || pattern.MatchString(token)
		}
		if !matched {
			t.Errorf("provider token family %q was not matched", parts)
		}
	}
}
