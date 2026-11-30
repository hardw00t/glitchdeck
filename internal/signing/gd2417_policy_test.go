package signing

import (
	"encoding/base64"
	"testing"
)

func TestGD2417ParseHeaders(t *testing.T) {
	for _, name := range []string{"X-Parse-Master-Key", "x-PARSE-read-only-Master-key"} {
		if !SensitiveHeader(name) {
			t.Errorf("credential header %q is not protected", name)
		}
	}
}

func TestGD2417SessionPathParameter(t *testing.T) {
	session := "opaque" + "-session"
	for _, tc := range []struct{ raw, want string }{
		{"/path;JSESSIONID=" + session + ";view=1/other;jsessionid=" + session + "?x=1", "/path;JSESSIONID=REDACTED;view=1/other;jsessionid=REDACTED?x=1"},
		{"http://127.0.0.1/path;jsessionid=" + session, "http://127.0.0.1/path;jsessionid=REDACTED"},
		{"/path;%6Asessionid=" + session + "%2Ftail;view=yes/next;jse%73sion%69d=" + session + "?x=1", "/path;%6Asessionid=REDACTED;view=yes/next;jse%73sion%69d=REDACTED?x=1"},
		{"/path;other%6Asessionid=ordinary;%6Asessionid=;bad%ZZ=ok", "/path;other%6Asessionid=ordinary;%6Asessionid=;bad%ZZ=ok"},
		{"/path;otherjsessionid=ordinary?x=;jsessionid=ordinary", "/path;otherjsessionid=ordinary?x=;jsessionid=ordinary"},
	} {
		if got := RedactQuery(tc.raw); got != tc.want {
			t.Errorf("RedactQuery(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}
}

func TestGD2417PKCEVerifierName(t *testing.T) {
	if !SensitiveQueryName("credentials[CODE_VERIFIER]") || SensitiveQueryName("code_verifier_count") {
		t.Fatal("credential policy must protect the verifier without protecting unrelated fields")
	}
}

func TestGD2417BasicAfterCarriageReturn(t *testing.T) {
	encoded := base64.StdEncoding.EncodeToString([]byte("example:" + "synthetic-password"))
	for _, name := range []string{"Authorization", "Proxy-Authorization"} {
		if !MatchesCredential("progress 100%\r" + name + ": Basic " + encoded) {
			t.Errorf("missed %s line after carriage return", name)
		}
	}
}
