package proxy

import (
	"net/url"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

func TestGD2425DottedFormPreview(t *testing.T) {
	for _, name := range []string{"credentials%2Epassword", "credentials[user.password]", "credentials[user].password"} {
		body := name + "=" + url.QueryEscape("opaque fixture "+"phrase")
		if safeFormPreview(new(signing.Sensitive), body) {
			t.Errorf("preview accepted a populated credential field %s", name)
		}
	}
	if !safeFormPreview(new(signing.Sensitive), "credentials.password_hint=ordinary") {
		t.Fatal("preview rejected an ordinary dotted field")
	}
}
