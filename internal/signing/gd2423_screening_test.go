package signing

import (
	"strings"
	"testing"
)

func TestGD2423RequestTargetTelegramCredential(t *testing.T) {
	secret := "12345:" + "abc_DEF"
	for _, raw := range []string{"//bot" + secret + "/getMe", "/prefix%2Fbot" + secret + "%2FgetMe", "/bot" + secret + "%2FgetMe", "/prefix;x=1%2fbot" + secret + "%2fgetMe?keep=yes"} {
		if got := RedactQuery(raw); strings.Contains(got, secret) {
			t.Errorf("request target %q exposed credential: %q", raw, got)
		}
	}
	if got := RedactQuery("/prefix%2Fbot" + secret + "%2FgetMe?keep=yes"); got != "/REDACTED?keep=yes" {
		t.Error("withheld request path is not replayable")
	}
	url := "//bot" + secret + "/getMe"
	if got := RedactURL(url); got != url {
		t.Errorf("URL authority changed: %q", got)
	}
}

func TestGD2423RelativeTelegramFormValue(t *testing.T) {
	secret := "12345:" + "abc_DEF"
	for _, value := range []string{"file/bot" + secret + "/getMe", "file%2Fbot" + secret + "%2FgetMe", "file;x=1%2Fbot" + secret + "%2FgetMe"} {
		if !FormURLHasCredential(value) {
			t.Errorf("form value %q was not screened", value)
		}
	}
}
