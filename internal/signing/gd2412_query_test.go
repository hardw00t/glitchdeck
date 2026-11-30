package signing

import "testing"

func TestGD2412CloudSignaturesRedacted(t *testing.T) {
	secret := "fixture-" + "signature"
	for _, name := range []string{"X-Goog-Signature", "%78-AmZ-SiGnAtUrE"} {
		if got := RedactQuery("/path?" + name + "=" + secret + "&keep=yes"); got != "/path?"+name+"=REDACTED&keep=yes" {
			t.Errorf("cloud signature leaked: %q", got)
		}
	}
}
