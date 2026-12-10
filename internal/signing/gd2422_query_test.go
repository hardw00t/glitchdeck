package signing

import (
	"strings"
	"testing"
)

func TestGD2422CredentialQueryNames(t *testing.T) {
	secret := strings.Join([]string{"opaque", "fixture"}, "-")
	for _, name := range []string{"PwD", "PHPSESSID", "X-Plex-Token"} {
		input := "/?" + name + "=" + secret + "&keep=ordinary"
		if got := RedactURL(input); got != "/?"+name+"=REDACTED&keep=ordinary" {
			t.Errorf("query %s not redacted or ordinary data changed", name)
		}
		if name := name + "-suffix"; SensitiveQueryName(name) {
			t.Errorf("non-exact name %s was marked sensitive", name)
		}
	}
}
