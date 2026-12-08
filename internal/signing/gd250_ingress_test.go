package signing

import (
	"crypto/rand"
	"encoding/hex"
	"strings"
	"testing"
)

func TestGD250IngressTokenEnvironment(t *testing.T) {
	var raw [24]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	token := hex.EncodeToString(raw[:])
	const name = "GD250_INGRESS"
	for _, tc := range []struct {
		name, value string
		valid       bool
	}{
		{name, token, true},
		{name, "", false},
		{name, " " + token, false},
		{name, token + ",again", false},
		{name, token + "\n", false},
		{"", token, false},
		{"not " + token, token, false},
		{"whsec_" + token, token, false},
	} {
		if tc.name != "" && !strings.Contains(tc.name, " ") {
			t.Setenv(tc.name, tc.value)
		}
		verifier, err := LoadIngressToken(tc.name)
		if tc.valid {
			if err != nil || !verifier.Matches(token) || verifier.Matches(token+"x") {
				t.Fatal("valid token could not be verified exactly")
			}
		} else if verifier != nil || err == nil || strings.Contains(err.Error(), token) {
			t.Fatal("invalid token environment was accepted or disclosed")
		}
	}
	if _, err := LoadIngressToken("GD250_UNSET_" + token); err == nil {
		t.Fatal("unset environment was accepted")
	}
}
