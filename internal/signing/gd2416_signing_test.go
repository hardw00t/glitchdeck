package signing

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestGD2416RetentionCharacterReferences(t *testing.T) {
	secret := "local:&" + strings.Repeat("Q", 24)
	for name, value := range map[string]string{
		"decimal":        "local&#58;&" + secret[7:],
		"hex":            "local&#x3a;&" + secret[7:],
		"named":          "local:&amp;" + secret[7:],
		"nested base64":  base64.StdEncoding.EncodeToString([]byte("local:&amp;" + secret[7:])),
		"nested percent": "local:%26amp%3B" + secret[7:],
	} {
		t.Run(name, func(t *testing.T) {
			var previous, retained Sensitive
			previous.addSecret(secret)
			retained.RetainMatchingFrom(&previous, []string{value})
			if !retained.Matches(secret) {
				t.Fatal("character reference discarded prior credential")
			}
		})
	}
}

func TestGD2416RetentionDoesNotRescanBinaryBase64(t *testing.T) {
	secret := "local:" + strings.Repeat("Q", 24)
	binary := "\xfflocal&colon;" + secret[6:]
	var previous, retained Sensitive
	previous.addSecret(secret)
	retained.RetainMatchingFrom(&previous, []string{base64.StdEncoding.EncodeToString([]byte(binary))})
	if retained.Matches(secret) {
		t.Fatal("binary base64 was recursively scanned as text")
	}
}

func TestGD2416RetentionDropsUnrelatedCredential(t *testing.T) {
	secret := "local:" + strings.Repeat("Q", 24)
	var previous, retained Sensitive
	previous.addSecret(secret)
	retained.RetainMatchingFrom(&previous, []string{"ordinary text"})
	if retained.Matches(secret) {
		t.Fatal("unrelated credential retained")
	}
}

func TestGD2416SensitiveAPIKeyQuery(t *testing.T) {
	for _, name := range []string{"api-key", "API-KEY", "outer[api-key]"} {
		if !SensitiveQueryName(name) {
			t.Errorf("credential query name %q not recognized", name)
		}
	}
	if got := RedactURL("http://127.0.0.1/?api-key=value"); strings.Contains(got, "value") {
		t.Errorf("credential leaked in URL: %s", got)
	}
	if !HasPlainFormCredential("api-key=value") {
		t.Error("credential form field not recognized")
	}
}

func TestGD2416SensitiveTableauHeader(t *testing.T) {
	if !SensitiveHeader("X-Tableau-Auth") {
		t.Fatal("Tableau authentication header not recognized")
	}
}
