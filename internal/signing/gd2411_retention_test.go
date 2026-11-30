package signing

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestGD2411RetentionNestedBase64AndEscapes(t *testing.T) {
	secret := strings.Repeat("credential", 3) + "!"
	unrelated := strings.Repeat("unrelated", 3) + "!"
	encode := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	for name, value := range map[string]string{
		"nested":                    encode(encode(secret)),
		"percent in decoded base64": encode(strings.TrimSuffix(secret, "!") + "%2521"),
		"base64 after percent":      encode(strings.ReplaceAll(encode(secret), "=", "%3D")),
		"folded decoded base64":     encode("prefix\n" + encode(secret)),
	} {
		t.Run(name, func(t *testing.T) {
			var previous, retained Sensitive
			previous.addSecret(secret)
			previous.addSecret(unrelated)
			retained.RetainMatchingFrom(&previous, []string{value})
			if !retained.Matches(secret) {
				t.Fatal("nested retained credential lost protection")
			}
		})
	}
}

func TestGD2411RetentionNestedDigestAfterControlByte(t *testing.T) {
	digest := strings.Repeat("01234567", 8)
	encoded := base64.StdEncoding.EncodeToString([]byte(digest))
	encoded = base64.StdEncoding.EncodeToString([]byte("\x00" + encoded))
	var previous, retained Sensitive
	previous.addDigest(digest)
	retained.RetainMatchingFrom(&previous, []string{encoded})
	if !retained.Matches(digest) {
		t.Fatal("nested digest after a control byte lost protection")
	}
}

func TestGD2411RetentionIncompleteNestedScanPreservesObservations(t *testing.T) {
	secret := strings.Repeat("credential", 3) + "!"
	encoded := "unfinished%"
	for range 10 {
		encoded = base64.StdEncoding.EncodeToString([]byte(encoded))
	}
	var previous, retained Sensitive
	previous.addSecret(secret)
	retained.RetainMatchingFrom(&previous, []string{encoded})
	if !retained.Matches(secret) {
		t.Fatal("incomplete nested scan discarded previous observation")
	}
}
