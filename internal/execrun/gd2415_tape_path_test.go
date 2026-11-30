package execrun

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

func TestGD2415EncodedTapePath(t *testing.T) {
	credential := "gh" + "p_" + strings.Repeat("x", 36) + " >>>>>>"
	for _, encoding := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.StdEncoding} {
		component := encoding.EncodeToString([]byte(credential))
		for _, path := range []string{"examples/tapes/" + component + ".tape.yaml", `C:\tapes\` + component + `\clean.tape.yaml`} {
			e := Envelope{Tape: path}
			e.ScreenSigningOutput(nil)
			if e.Tape != "[redacted]" {
				t.Error("unsigned report disclosed an encoded credential in a tape path")
			}
		}
	}
	const ordinary = "examples/tapes/openai-sse-truncate-rst.tape.yaml"
	e := Envelope{Tape: ordinary}
	e.ScreenSigningOutput(nil)
	if e.Tape != ordinary {
		t.Errorf("ordinary tape path changed: %q", e.Tape)
	}
}

func TestGD2415EncodedTapePathWithRegistry(t *testing.T) {
	const env = "GD2415_EXEC_TAPE_PATH_KEY"
	key := "fixture-" + "opaque-tape-key"
	t.Setenv(env, key)
	var registry signing.Sensitive
	(signing.Config{SecretEnv: env}).ObserveSecret(&registry)
	e := Envelope{Tape: "examples/" + base64.RawURLEncoding.EncodeToString([]byte(key)) + ".tape.yaml"}
	e.ScreenSigningOutput(&registry)
	if e.Tape != "[redacted]" {
		t.Fatal("report disclosed the encoded signing key in a tape path")
	}
}
