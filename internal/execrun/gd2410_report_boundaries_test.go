package execrun

import (
	"reflect"
	"testing"
)

func TestGD2410CurlWriteOutAmbiguousHeader(t *testing.T) {
	for _, flag := range []string{"-w", "-sw", "--write-out"} {
		args := []string{"curl", flag, "-H", "Authorization: " + "fixture-private"}
		original := append([]string(nil), args...)
		got := reportCommand(args)
		if got[3] != "[redacted]" || !reflect.DeepEqual(args, original) {
			t.Fatalf("%s: header not screened or argv mutated: %v", flag, got)
		}
	}
}
