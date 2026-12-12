package signing

import "testing"

func TestGD2427OAuthQueryAndFormNames(t *testing.T) {
	secret := "opaque" + "%26fixture"
	for _, name := range []string{"oauth_signature", "x-foo-signature", "request.signature", "request[oauth_token_secret]", "oauth_consumer_secret", "oauth.client-secret-value"} {
		if got := RedactURL("/?" + name + "=" + secret); got != "/?"+name+"=REDACTED" {
			t.Errorf("credential query %q not redacted", name)
		}
		if !HasPlainFormCredential(name + "=" + secret) {
			t.Errorf("credential form field %q not detected", name)
		}
	}
	for _, name := range []string{"password_hint", "form[password_hint]", "oauth_token_expires_in", "designature", "signature_algorithm", "non-oauth-client-secret-value"} {
		if SensitiveQueryName(name) {
			t.Errorf("ordinary name %q marked sensitive", name)
		}
	}
}
