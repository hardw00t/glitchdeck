package execrun

import (
	"reflect"
	"testing"
)

func TestGD248U9CurlCertificateOperandConsumedOnce(t *testing.T) {
	for _, flag := range []string{"--cert", "--proxy-cert", "-E"} {
		args := []string{"curl", flag, "-H", "Authorization: harmless-fixture", "--proxy-cert", "file:fixture-password"}
		want := []string{"curl", flag, "-H", "Authorization: harmless-fixture", "--proxy-cert", "[redacted]"}
		if got := reportCommand(args); !reflect.DeepEqual(got, want) {
			t.Fatal("certificate operand was reinterpreted or later certificate was not screened")
		}
	}
	password := "fixture-" + "curl-password"
	for _, args := range [][]string{
		{"curl", "--cert", "-H", "--user", "alice:" + password},
		{"curl", "--user-agent", "--proxy-cert", "--user", "alice:" + password},
	} {
		original := append([]string(nil), args...)
		if got := reportCommand(args); got[len(got)-1] != "[redacted]" || !reflect.DeepEqual(args, original) {
			t.Fatal("certificate parsing exposed a password or changed argv")
		}
	}
}
