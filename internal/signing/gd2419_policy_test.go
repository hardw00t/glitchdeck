package signing

import (
	"net/url"
	"strings"
	"testing"
)

func TestGD2419RetentionMarkup(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	secret := "fixture-" + strings.Repeat("z", 24)
	for _, value := range []string{
		"<p>unrelated</p>",
		digest[:32] + "<wbr>" + digest[32:],
		url.QueryEscape("<span>unrelated</span>"),
	} {
		var previous, retained Sensitive
		previous.addSecret(secret)
		previous.addDigest(digest)
		retained.RetainMatchingFrom(&previous, []string{value})
		if !retained.Matches(secret) || !retained.Matches(digest) {
			t.Errorf("markup did not retain prior observations: %q", value)
		}
	}
	var previous, retained Sensitive
	previous.addSecret(secret)
	retained.RetainMatchingFrom(&previous, []string{"1 < 2 and 3 > 2"})
	if retained.Matches(secret) {
		t.Error("ordinary comparison text retained an unrelated observation")
	}
}

func TestGD2419NestedURLUserinfo(t *testing.T) {
	for _, value := range []string{
		"https://user:pass@192.0.2.1/callback",
		"https://user:pass%2Fword@192.0.2.1/callback",
		"https://user@192.0.2.1/callback",
	} {
		for _, encoded := range []string{value, url.QueryEscape(value)} {
			raw := "/login?next=" + encoded + "&page=two"
			if got := RedactURL(raw); got != "/login?next=REDACTED&page=two" {
				t.Errorf("nested URL userinfo leaked: %q", got)
			}
		}
	}
}

func TestGD2419CredentialNames(t *testing.T) {
	for _, name := range []string{"SAMLResponse", "samlresponse", "X-Amz-Security-Token", "x-amz-security-token", "nested[SAMLResponse]"} {
		if got := RedactQuery("/callback?" + name + "=opaque"); got != "/callback?"+name+"=REDACTED" {
			t.Errorf("credential field was not redacted: %q", got)
		}
	}
	if !SensitiveHeader("X-Auth-User-Service-Key") {
		t.Error("service key header was not recognized")
	}
	if SensitiveQueryName("expires_in") {
		t.Error("ordinary expiration field became sensitive")
	}
}
