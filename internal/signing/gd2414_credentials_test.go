package signing

import (
	"encoding/base64"
	"testing"
)

func TestGD2414CredentialMemberNames(t *testing.T) {
	secret := "fixture-" + "value"
	if got := RedactURL("/?RefreshToken=" + secret + "&data[OAuth_Token]=" + secret + "&keep=yes"); got != "/?RefreshToken=REDACTED&data[OAuth_Token]=REDACTED&keep=yes" {
		t.Error("URL retained a credential value or changed the ordinary parameter")
	}
	for _, name := range []string{"refreshToken", "OAUTH_TOKEN"} {
		if !HasJSONCredential(`{"nested":[{"`+name+`":"`+secret+`"}]}`, nil) {
			t.Errorf("missed credential member %s", name)
		}
	}
}

func TestGD2414BasicAuthorizationClassifier(t *testing.T) {
	token := base64.StdEncoding.EncodeToString([]byte("fixture:" + "secret!"))
	for _, header := range []string{"Authorization: Basic ", "proxy-AUTHORIZATION:\tBaSiC "} {
		if !MatchesCredential("> " + header + token + "\n") {
			t.Error("missed Basic authorization credentials")
		}
	}
	for _, text := range []string{"ordinary Basic documentation", "X-Authorization: Basic " + token, "X.Authorization: Basic " + token, "Authorization: Basic ?not-a-token"} {
		if MatchesCredential(text) {
			t.Error("classified ordinary text as Basic authorization")
		}
	}
}
