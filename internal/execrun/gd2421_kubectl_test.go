package execrun

import (
	"slices"
	"testing"
)

func TestGD2421KubectlCommandReport(t *testing.T) {
	secret := "opaque-" + "fixture-bearer"
	for _, tc := range []struct {
		name string
		args []string
		want []string
	}{
		{"separate", []string{"kubectl", "get", "pods", "--token", secret, "--namespace", "default"}, []string{"kubectl", "get", "pods", "--token", "[redacted]", "--namespace", "default"}},
		{"attached", []string{`C:\tools\kubectl.exe`, "get", "pods", "--token=" + secret}, []string{`C:\tools\kubectl.exe`, "get", "pods", "[redacted]"}},
		{"missing operand", []string{"kubectl", "--token"}, []string{"kubectl", "--token"}},
		{"unrelated command", []string{"fixture", "--token", "ordinary"}, []string{"fixture", "--token", "ordinary"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := slices.Clone(tc.args)
			if got := RedactCommand(tc.args); !slices.Equal(got, tc.want) {
				t.Error("unexpected report argv")
			}
			if !slices.Equal(tc.args, original) {
				t.Error("child argv changed")
			}
		})
	}
}
