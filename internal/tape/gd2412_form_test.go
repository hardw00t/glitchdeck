package tape

import (
	"encoding/binary"
	"errors"
	"strings"
	"testing"
)

func TestGD2412FormCredentialsBlocked(t *testing.T) {
	secret := "fixture-" + "credential"
	for _, body := range []string{"token=" + secret, "%70AsSwOrD=" + secret, "safe=ok&access_token=&client_secret=" + secret, "token=RED" + "ACTED"} {
		for _, encoded := range []bool{false, true} {
			wire, media := body, "application/x-www-form-urlencoded"
			if encoded {
				raw := []byte{0xff, 0xfe}
				for _, r := range body {
					raw = binary.LittleEndian.AppendUint16(raw, uint16(r))
				}
				wire, media = string(raw), media+"; charset=utf-16le"
			}
			for _, redact := range []bool{false, true} {
				_, _, err := scanBody(wire, false, "", media, "", "$.body", redact)
				var blocked *ExportBlockedError
				if !errors.As(err, &blocked) || blocked.Kind != "credential_form" || strings.Contains(err.Error(), secret) {
					t.Errorf("credential form was not safely blocked (encoded=%v redact=%v): %v", encoded, redact, err)
				}
			}
		}
	}
}

func TestGD2412FormEmptyAndURLUnchanged(t *testing.T) {
	for _, body := range []string{"token=&safe=value", "mode=normal"} {
		if _, _, err := scanBody(body, false, "", "application/x-www-form-urlencoded", "", "$.body", false); err != nil {
			t.Errorf("safe form blocked: %v", err)
		}
	}
	secret := "fixture-" + "credential"
	if _, _, err := scanText("/path?token="+secret, "$.url", false); err != nil {
		t.Errorf("URL behavior changed: %v", err)
	}
}
