package signing

import "testing"

func TestGD2413CredentialQueryNames(t *testing.T) {
	secret := "fixture-" + "opaque"
	for _, name := range []string{"user%5Bpassword%5D", "data[auth][Client_Secret]", "DEVICE_CODE", "token[]"} {
		if got := RedactQuery("/path?" + name + "=" + secret + "&keep=yes"); got != "/path?"+name+"=REDACTED&keep=yes" {
			t.Errorf("credential field %q was not redacted", name)
		}
	}
	for _, name := range []string{"data[password_hint]", "data[display]password", "device_codes"} {
		if SensitiveQueryName(name) {
			t.Errorf("ordinary field %q classified as a credential", name)
		}
	}
}
