package execrun

import (
	"reflect"
	"strings"
	"testing"
)

func TestGD2414CurlBodyOperandsAreReportOnly(t *testing.T) {
	secret := "private" + "-body-value"
	for _, args := range [][]string{
		{"curl", "-d", secret}, {"curl", "-d" + secret}, {"curl", "-sSd" + secret},
		{"curl", "--data", secret}, {"curl", "--data=" + secret},
		{"curl", "--data-raw", secret}, {"curl", "--data-binary=" + secret},
		{"curl", "--data-urlencode", secret}, {"curl", "--json=" + secret},
		{"curl", "-F", secret}, {"curl", "-sF" + secret}, {"curl", "--form=" + secret},
		{"curl", "--form-string", secret}, {"curl", "--url-query=" + secret},
		{"curl", "--expand-data", secret}, {"curl", "--expand-json=" + secret},
		{`C:\tools\curl.exe`, "--data", secret},
	} {
		original := append([]string(nil), args...)
		got := reportCommand(args)
		if strings.Contains(strings.Join(got, " "), secret) || !reflect.DeepEqual(args, original) {
			t.Errorf("reportCommand(%q) = %q, original now %q", original, got, args)
		}
	}
}

func TestGD2414WindowsShellAndEnvPaths(t *testing.T) {
	secret := "private" + "-shell-value"
	for _, args := range [][]string{
		{`C:\tools\bash.exe`, "-c", "echo " + secret},
		{`C:\tools\env`, "A=1", `C:\tools\bash.exe`, "-c", "echo " + secret},
	} {
		original := append([]string(nil), args...)
		got := reportCommand(args)
		if strings.Contains(strings.Join(got, " "), secret) || !reflect.DeepEqual(args, original) {
			t.Errorf("reportCommand(%q) = %q, original now %q", original, got, args)
		}
	}
}

func TestGD2414CurlVariableAndVendorHeaderRedaction(t *testing.T) {
	secret := "fixture-" + "private-value"
	for _, args := range [][]string{
		{"curl", "--variable", "name=" + secret},
		{"curl", "--variable=name=" + secret},
		{"curl", "--variable", "%name=" + secret},
		{"curl", "--expand-variable", "name=" + secret},
		{"curl", "--expand-variable=name=" + secret},
		{"curl", "-H", "X-JFrog-Art-Api: " + secret},
		{"curl", "-HX-JFrog-Art-Api: " + secret},
		{"curl", "--proxy-header=X-Registry-Config: " + secret},
	} {
		original := append([]string(nil), args...)
		if got := reportCommand(args); strings.Contains(strings.Join(got, " "), secret) || !reflect.DeepEqual(args, original) {
			t.Errorf("reportCommand(%q) = %q, original now %q", original, got, args)
		}
	}
	for _, args := range [][]string{
		{"curl", "--variable", "name@file"},
		{"curl", "--variable=%name"},
		{"curl", "-H", "Accept: text/plain"},
	} {
		if got := reportCommand(args); !reflect.DeepEqual(got, args) {
			t.Errorf("reportCommand(%q) = %q", args, got)
		}
	}
}
