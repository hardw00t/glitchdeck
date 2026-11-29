package tape

import (
	"errors"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/signing"
)

func TestProtectedYAMLBodyExport(t *testing.T) {
	const env = "GD_YAML_FIXTURE_KEY"
	suffix := strings.Repeat("k", 24)
	t.Setenv(env, "local-"+suffix)
	registry := new(signing.Sensitive)
	(signing.Config{SecretEnv: env}).ObserveSecret(registry)
	body := `secret: "local-\x6b` + suffix[1:] + `"`
	for _, media := range []string{"application/yaml", "text/x-yaml", "application/example+yaml"} {
		for _, configured := range []bool{false, true} {
			doc := Tape{Cassettes: []Cassette{{Response: CassetteResponse{Status: 200, Headers: map[string]string{"Content-Type": media}, Body: body}}}}
			if configured {
				doc.Script = []Step{{HTTP: &HTTP{Signing: &signing.Config{Mode: "preserve"}}}}
			} else {
				doc = doc.WithSigningProtection(registry)
			}
			_, err := PrepareExport(doc, false)
			var blocked *ExportBlockedError
			if !errors.As(err, &blocked) || blocked.Kind != "unscannable_encoding" {
				t.Errorf("protected YAML was not blocked (%s, configured=%t)", media, configured)
			}
			clean, err := PrepareExport(doc, true)
			if err != nil || clean.Cassettes[0].Response.Body != "REDACTED" {
				t.Errorf("protected YAML was not replaced (%s, configured=%t)", media, configured)
			}
		}
	}
}

func TestPreserveSigningRefusesHTTP2Debug(t *testing.T) {
	t.Setenv("GODEBUG", "http2debug="+"2")
	step := Step{HTTP: &HTTP{Signing: &signing.Config{Scheme: "stripe", SecretEnv: "GD_PRESERVE_TEST_KEY", Mode: "preserve"}}}
	rules := []fault.Rule{{ID: "preserve", Enabled: true, Fault: fault.Fault{Type: "dup-webhook", Params: map[string]any{
		"signing": map[string]any{"scheme": "stripe", "secret_env": "GD_PRESERVE_TEST_KEY", "mode": "preserve"},
	}}}}
	for _, doc := range []Tape{{Script: []Step{step}}, {Rules: rules}, {ConfigChanges: []ConfigChange{{Rules: rules}}}} {
		if !errors.Is(doc.CheckSigningDebug(), signing.ErrHTTP2Debug) {
			t.Error("preserve signing was admitted with HTTP/2 debug logging")
		}
	}
}

func TestStripeSignatureExportClassifierVersions(t *testing.T) {
	digest := strings.Repeat("aB", 16) + strings.Repeat("Cd", 16)
	for _, version := range []string{"v0", "v1"} {
		value := version + "=" + digest
		doc := Tape{Script: []Step{{HTTP: &HTTP{Path: "/", Body: value}}}}
		var blocked *ExportBlockedError
		if _, err := PrepareExport(doc, false); !errors.As(err, &blocked) || blocked.Kind != "stripe_signature" {
			t.Errorf("export did not classify %s mixed-case signature", version)
		}
	}
}
