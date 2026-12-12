package signing

import "testing"

func TestGD2427NestedOAuthSecret(t *testing.T) {
	value := "opaque" + "%26fixture"
	for _, name := range []string{
		"request.oauth.client-secret-value",
		"request.context.OAuth.client-secret-value",
		"request[context.oauth.client-secret-value]",
	} {
		if got := RedactURL("/?" + name + "=" + value); got != "/?"+name+"=REDACTED" {
			t.Errorf("nested OAuth credential %q not redacted", name)
		}
	}
	for _, name := range []string{"request.xoauth.client-secret-value", "request.oauth.token_expires_in"} {
		url := "/?" + name + "=ordinary"
		if got := RedactURL(url); got != url {
			t.Errorf("ordinary query %q redacted", name)
		}
	}
}
