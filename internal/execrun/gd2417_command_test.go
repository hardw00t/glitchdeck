package execrun

import (
	"reflect"
	"testing"
)

func TestGD2417CurlProxy10ReportCopy(t *testing.T) {
	proxy := "user:" + "fixture-password" + "@127.0.0.1:8080"
	for _, flag := range []string{"--proxy1.0", "--expand-proxy1.0"} {
		for _, operand := range []string{proxy, "http://" + proxy, "{{proxy}}"} {
			if operand == "{{proxy}}" && flag == "--proxy1.0" {
				continue
			}
			for _, attached := range []bool{false, true} {
				args := []string{"curl", flag, operand}
				if attached {
					args = []string{"curl", flag + "=" + operand}
				}
				original := append([]string(nil), args...)
				got := RedactCommand(args)
				if got[len(got)-1] != "[redacted]" || !reflect.DeepEqual(args, original) {
					t.Errorf("%q => %q, original %q", original, got, args)
				}
			}
		}
		args := []string{"curl", flag, "127.0.0.1:8080"}
		if got := RedactCommand(args); !reflect.DeepEqual(got, args) {
			t.Errorf("clean proxy changed: %q", got)
		}
	}
}
