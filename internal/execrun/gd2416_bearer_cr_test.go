package execrun

import (
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

func TestGD2416BearerCarriageReturn(t *testing.T) {
	secret := "tok" + "enValue"
	if !signing.MatchesBearerHeader("progress\rAuthorization: Bearer " + secret) {
		t.Error("Bearer header after CR was not detected")
	}
	for _, split := range []bool{false, true} {
		for _, retainedCR := range []bool{false, true} {
			var out tail
			out.limit = 32
			prefix := "progress\rAuthorization: Bearer "
			if retainedCR {
				prefix = strings.Repeat("x", 600) + prefix
			}
			value := prefix + strings.Repeat(secret, 100) + "\rSAFE"
			if split {
				for _, b := range []byte(value) {
					out.Write([]byte{b})
				}
			} else {
				out.Write([]byte(value))
			}
			if got := out.String(); got != "SAFE" {
				t.Errorf("split=%v retainedCR=%v: got %q", split, retainedCR, got)
			}
			if got := out.render(false); got != strings.TrimSpace(value[len(value)-32:]) {
				t.Errorf("terminal changed: %q", got)
			}
		}
	}
	for _, split := range []bool{false, true} {
		var out tail
		out.limit = 32
		value := "progress\rAuthorization: Bearer " + strings.Repeat(secret, 100)
		if split {
			for _, b := range []byte(value) {
				out.Write([]byte{b})
			}
		} else {
			out.Write([]byte(value))
		}
		if got := out.String(); got != "" {
			t.Errorf("split=%v: leaked %q", split, got)
		}
	}
}

func TestGD2416BasicTrackerPreserved(t *testing.T) {
	var out tail
	out.limit = 32
	out.Write([]byte("Authorization: Basic " + strings.Repeat("YW"+"Jj", 200) + "\rSAFE"))
	if got := out.render(false); got != "" {
		t.Errorf("Basic terminal tracking changed: %q", got)
	}
}

func TestGD2416TerminalBasicScreenAfterEvictedBearer(t *testing.T) {
	out := tail{limit: 32}
	out.Write([]byte("Authorization: Bearer " + ("no" + "te") + "\r" +
		"Authorization: Basic " + strings.Repeat("YW"+"Jj", 130) + "\nOK"))
	if got := out.render(false); got != "OK" {
		t.Error("terminal retained bytes from the Basic credential")
	}
}
