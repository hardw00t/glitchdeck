package signing

import (
	"strings"
	"testing"
)

func TestGD2423TelegramBotPath(t *testing.T) {
	token := strings.Join([]string{"123", "456789:", "opaque_fixture-credential"}, "")
	for _, tc := range []struct{ raw, want string }{
		{"/bot" + token + "/getMe?keep=1", "/botREDACTED/getMe?keep=1"},
		{"http://127.0.0.1/file/%62ot" + strings.Replace(token, ":", "%3a", 1) + "/a.jpg", "http://127.0.0.1/file/botREDACTED/a.jpg"},
		{"/bot" + token + "/getMe;jsessionid=session?keep=1", "/botREDACTED/getMe;jsessionid=REDACTED?keep=1"},
		{"/botany:guide/getMe", "/botany:guide/getMe"},
		{"/redirect?next=%2Fbot" + strings.Replace(token, ":", "%3A", 1) + "%2FgetMe", "/redirect?next=REDACTED"},
		{"http://bot" + token + "@127.0.0.1/getMe", "http://bot" + token + "@127.0.0.1/getMe"},
	} {
		if got := RedactURL(tc.raw); got != tc.want {
			t.Errorf("published path mismatch: got %q, want %q", got, tc.want)
		}
	}
}

func TestGD2423TelegramFormURL(t *testing.T) {
	token := strings.Join([]string{"123", "456789:", "opaque_fixture-credential"}, "")
	if !FormURLHasCredential("/bot" + token + "/getMe") {
		t.Fatal("form URL exposed a bot credential")
	}
}
