package tape

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
)

func TestGD2418DecodedFormVariants(t *testing.T) {
	for _, body := range []string{"token=x", "data=" + url.QueryEscape(`{"token":"opaque"}`)} {
		encoded := base64.StdEncoding.EncodeToString([]byte(body))
		if _, _, err := scanBody(encoded, false, "", "text/plain", "", "$.body", false); err == nil {
			t.Errorf("encoded form accepted: %s", body)
		}
	}
}

func TestGD2418DecodedScriptStillBlocks(t *testing.T) {
	body := base64.StdEncoding.EncodeToString([]byte(`<script></script><input name="token" value="opaque">`))
	budget := &scanBudget{remaining: 64 << 20, httpBody: true, protectSigning: true}
	if err := budget.checkSigningBase64(body, "$.body", 0); err == nil {
		t.Fatal("encoded script accepted")
	}
}

func TestGD2418NamedEntityRecordedBearer(t *testing.T) {
	msg := "Authorization&colon; Bearer " + "opaque-fixture"
	input := Tape{Script: []Step{{WS: &WS{Path: "/ws", Messages: []string{msg}}}}}
	if _, err := PrepareExport(input, false); err == nil {
		t.Fatal("named entity bearer accepted")
	}
	out, err := PrepareExport(input, true)
	if err != nil || out.Script[0].WS.Messages[0] != "REDACTED" {
		t.Fatalf("named entity bearer not masked: %v", err)
	}
}

func TestGD2418SrcsetCredential(t *testing.T) {
	for _, attr := range []string{"srcset", "imagesrcset"} {
		for _, tc := range []struct {
			value   string
			blocked bool
		}{
			{"/one 1x, /two?token=opaque 2x", true},
			{"/one 1x, /two?size=2 2x", false},
		} {
			_, _, err := scanBody(`<img `+attr+`="`+tc.value+`">`, false, "", "text/html", "", "$.body", false)
			if (err != nil) != tc.blocked {
				t.Errorf("%s %q: %v", attr, tc.value, err)
			}
		}
	}
}

func TestGD2418SemicolonPreservesExistingRedaction(t *testing.T) {
	secret := "gh" + "p_" + strings.Repeat("A1b2C3d4E5", 3) + "f6G7h8"
	body := "normal=hi&token=" + secret + "&note=hello;ordinary=world"
	clean, changed, err := scanBody(body, false, "", "", "", "$.body", true)
	if err != nil || !changed || strings.Contains(clean, secret) {
		t.Fatalf("existing field redaction lost: %v", err)
	}
}
