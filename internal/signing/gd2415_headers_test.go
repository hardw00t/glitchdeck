package signing

import "testing"

func TestGD2415CustomerEncryptionHeaders(t *testing.T) {
	for _, name := range []string{"X-Goog-Encryption-Key", "X-Goog-Copy-Source-Encryption-Key", "X-Ms-Encryption-Key"} {
		if !SensitiveHeader(name) {
			t.Errorf("%s would be retained at capture", name)
		}
	}
}

func TestGD2415JSONHeaderMembers(t *testing.T) {
	for _, body := range []string{
		`{"Authorization":"Basic ` + "dXNlcjpwYXNz" + `"}`,
		`{"headers":{"aUtHoRiZaTiOn":["Basic ` + "dXNlcjpwYXNz" + `"]}}`,
		`{"mytoken":"opaque"}`,
		`{"headers":{"Cookie":"session=opaque"}}`,
	} {
		if !HasJSONCredential(body, nil) {
			t.Error("credential header accepted in JSON")
		}
	}
	if HasJSONCredential(`{"authorized":true,"max_tokens":32,"Authorization":"","Cookie":[],"Set-Cookie":null}`, nil) {
		t.Error("ordinary or empty members blocked")
	}
}

func TestGD2415PrivateTokenQuery(t *testing.T) {
	if got := RedactQuery("/api?keep=1&private_token=opaque"); got != "/api?keep=1&private_token=REDACTED" {
		t.Errorf("unexpected screened URI: %q", got)
	}
}
