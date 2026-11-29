package tape

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

func TestV242SigningEnvRejectsCredentialPatterns(t *testing.T) {
	for _, prefix := range []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"} {
		name := "PREFIX_" + prefix + strings.Repeat("A", 24)
		if (signing.Config{Scheme: "stripe", SecretEnv: name}).Validate("signing") == nil {
			t.Fatal("credential-like environment name accepted")
		}
	}
	name := "PREFIX_AKIA" + strings.Repeat("A", 16)
	if (signing.Config{Scheme: "stripe", SecretEnv: name}).Validate("signing") == nil {
		t.Fatal("credential-like environment name accepted")
	}
	if (signing.Config{Scheme: "stripe", SecretEnv: "STRIPE_WEBHOOK_SECRET"}).Validate("signing") != nil {
		t.Fatal("ordinary environment name rejected")
	}
	for _, prefix := range []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"} {
		doc := Tape{Script: []Step{{HTTP: &HTTP{Body: prefix + strings.Repeat("A", 24)}}}}
		if _, err := PrepareExport(doc, false); err == nil {
			t.Fatal("GitHub credential export accepted")
		}
	}
}

func TestV242ExportBlocksSigningMaterialBeforePatternRedaction(t *testing.T) {
	secret := "local-" + "ghp_" + strings.Repeat("a", 24) + "-tail"
	t.Setenv("V242_SIGNING_KEY", secret)
	var sensitive signing.Sensitive
	if !(signing.Config{SecretEnv: "V242_SIGNING_KEY"}).Apply(http.Header{}, nil, &sensitive) {
		t.Fatal("test signing key unavailable")
	}
	for _, value := range []string{secret, fmt.Sprintf(`{"value":"\u%04x%s"}`, secret[0], secret[1:])} {
		doc := (Tape{Script: []Step{{HTTP: &HTTP{Body: value}}}}).WithSigningProtection(&sensitive)
		_, err := PrepareExport(doc, true)
		var blocked *ExportBlockedError
		if !errors.As(err, &blocked) || blocked.Kind != "signing_material" {
			t.Fatal("signing material was not blocked before redaction")
		}
	}
}

func TestV242SignedWebSocketUpgradeBodyRejected(t *testing.T) {
	for _, mode := range []string{"", "preserve"} {
		for _, method := range []string{"", "GET"} {
			h := HTTP{Method: method, Body: "payload", Headers: map[string]string{"connection": "keep-alive, UpGrAdE", "UPGRADE": "WebSocket"}, Signing: &signing.Config{Scheme: "stripe", SecretEnv: "V242_SIGNING_KEY", Mode: mode}}
			if h.validateSigning() == nil {
				t.Fatal("signed WebSocket upgrade with body accepted")
			}
			h.Body = ""
			if h.validateSigning() != nil {
				t.Fatal("bodyless WebSocket upgrade rejected")
			}
		}
	}
	h := HTTP{Method: "GET", Body: "payload", Headers: map[string]string{"Connection": "not-upgrade", "Upgrade": "websocket"}, Signing: &signing.Config{Scheme: "stripe", SecretEnv: "V242_SIGNING_KEY"}}
	if h.validateSigning() != nil {
		t.Fatal("non-upgrade request rejected")
	}
}
