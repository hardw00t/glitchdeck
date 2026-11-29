package execrun

import (
	"reflect"
	"strings"
	"testing"
)

func TestGD248_T13_ProxyCertReportCopy(t *testing.T) {
	secret := "fixture-" + strings.Repeat("P", 24)
	for _, args := range [][]string{{"curl", "--proxy-cert", "file:" + secret}, {"curl", "--proxy-cert=file:" + secret}} {
		original := append([]string(nil), args...)
		got := reportCommand(args)
		if strings.Contains(strings.Join(got, " "), secret) || !reflect.DeepEqual(args, original) {
			t.Fatal("proxy certificate password exposed or argv changed")
		}
	}
	if got := reportCommand([]string{"curl", "--proxy-cert", "file"}); !reflect.DeepEqual(got, []string{"curl", "--proxy-cert", "file"}) {
		t.Fatal("password-free certificate was redacted")
	}
}
