//go:build windows

package tlsmitm

import (
	"errors"
	"testing"
)

func TestGD2424RejectsUntrustedInheritedWrites(t *testing.T) {
	user, err := caUserSID()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, ace string
		unsafe    bool
	}{
		{"file write", "(A;OIIO;FW;;;WD)", true},
		{"file change permissions", "(A;OIIO;WD;;;WD)", true},
		{"file full access", "(A;OIIO;FA;;;WD)", true},
		{"directory write", "(A;CIIO;FW;;;WD)", true},
		{"file read", "(A;OIIO;FR;;;WD)", false},
		{"administrators write", "(A;OICIIO;FA;;;BA)", false},
		{"trusted write", "(A;OICIIO;FA;;;SY)", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			gd2424SetDACL(t, dir, "D:P(A;;FA;;;"+user+")"+tc.ace)
			err := checkCADir(dir)
			if tc.unsafe && !errors.Is(err, ErrInsecurePerms) {
				t.Fatalf("unsafe inherited write accepted: %v", err)
			}
			if !tc.unsafe && err != nil {
				t.Fatalf("safe inherited grant rejected: %v", err)
			}
		})
	}
}
