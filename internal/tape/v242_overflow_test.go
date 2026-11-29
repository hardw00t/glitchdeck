package tape

import (
	"errors"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

func TestExportsBlockInheritedSecretOverflow(t *testing.T) {
	const env = "GD_OVERFLOW_TEST_KEY"
	var session signing.Sensitive
	for i := range 256 {
		t.Setenv(env, strings.Repeat("q", 20)+string(rune(0x100+i)))
		(signing.Config{SecretEnv: env}).ObserveSecret(&session)
	}
	active := session.StartCapture()
	t.Setenv(env, strings.Repeat("z", 24))
	(signing.Config{SecretEnv: env}).ObserveSecret(&session)
	later := session.StartCapture()
	for _, registry := range []*signing.Sensitive{active, later} {
		doc := (Tape{Name: "ordinary"}).WithSigningProtection(registry)
		for _, redact := range []bool{false, true} {
			_, err := PrepareExport(doc, redact)
			var blocked *ExportBlockedError
			if !errors.As(err, &blocked) || blocked.Kind != "signing_material" {
				t.Error("overflow did not block the export")
			}
		}
	}
	var reset signing.Sensitive
	if _, err := PrepareExport((Tape{Name: "ordinary"}).WithSigningProtection(reset.StartCapture()), false); err != nil {
		t.Fatal("a fresh registry inherited discarded overflow")
	}
}
