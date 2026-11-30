package tape

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

func TestGD2411ExportNestedBase64SigningMaterial(t *testing.T) {
	secret := "synthetic-" + "signing material!"
	t.Setenv("GD2411_EXPORT_KEY", secret)
	var registry signing.Sensitive
	(signing.Config{SecretEnv: "GD2411_EXPORT_KEY"}).ObserveSecret(&registry)
	inner := base64.StdEncoding.EncodeToString([]byte(secret))
	escaped := fmt.Sprintf("%%%02X%s", inner[0], inner[1:])
	for _, value := range []string{
		inner,
		"attachment: " + inner,
		inner + "\x00",
		"\xff\x01" + inner + "\x00",
		escaped,
		"\x00" + escaped + "\x00",
	} {
		body := base64.StdEncoding.EncodeToString([]byte(value))
		doc := (Tape{Script: []Step{{HTTP: &HTTP{Body: body}}}}).WithSigningProtection(&registry)
		for _, redact := range []bool{false, true} {
			var blocked *ExportBlockedError
			if _, err := PrepareExport(doc, redact); !errors.As(err, &blocked) || blocked.Kind != "signing_material" {
				t.Errorf("nested signing material was not blocked (redact=%v): %v", redact, err)
			}
		}
	}
}

func TestGD2411ExportNestedBase64Budgets(t *testing.T) {
	value := strings.Repeat("safe text! ", 4)
	for range 2 {
		value = base64.RawStdEncoding.EncodeToString([]byte(value))
	}
	t.Run("bytes", func(t *testing.T) {
		budget := scanBudget{remaining: 4 * len(value)}
		var blocked *ExportBlockedError
		if err := budget.checkSigningBase64(value, "body", 0); !errors.As(err, &blocked) || blocked.Kind != "unsupported_encoding" {
			t.Errorf("nested scan did not enforce the byte budget: %v", err)
		}
	})
	t.Run("depth", func(t *testing.T) {
		for range 8 {
			value = base64.RawStdEncoding.EncodeToString([]byte(value))
		}
		var blocked *ExportBlockedError
		if _, err := PrepareExport(Tape{Name: value}, true); !errors.As(err, &blocked) || blocked.Kind != "unsupported_encoding" {
			t.Errorf("nested scan did not enforce the depth budget: %v", err)
		}
	})
}
