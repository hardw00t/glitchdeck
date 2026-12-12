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
		{"registry separate", []string{"kubectl", "create", "secret", "docker-registry", "demo", "--docker-password", secret}, []string{"kubectl", "create", "secret", "docker-registry", "demo", "--docker-password", "[redacted]"}},
		{"registry attached", []string{"kubectl", "create", "secret", "docker-registry", "demo", "--docker-password=" + secret}, []string{"kubectl", "create", "secret", "docker-registry", "demo", "[redacted]"}},
		{"generic separate", []string{"kubectl", "create", "secret", "generic", "demo", "--from-literal", "color=" + secret}, []string{"kubectl", "create", "secret", "generic", "demo", "--from-literal", "[redacted]"}},
		{"generic attached", []string{"kubectl", "create", "secret", "generic", "demo", "--from-literal=color=" + secret}, []string{"kubectl", "create", "secret", "generic", "demo", "[redacted]"}},
		{"nice", []string{"nice", "kubectl", "--token", secret}, []string{"nice", "kubectl", "--token", "[redacted]"}},
		{"nice adjustment", []string{"env", "nice", "-n", "5", "--", "kubectl", "--token", secret}, []string{"env", "nice", "-n", "5", "--", "kubectl", "--token", "[redacted]"}},
		{"nice unknown option", []string{"nice", "--unknown", "kubectl", "--token", secret}, []string{"nice", "[redacted]", "[redacted]", "[redacted]", "[redacted]"}},
		{"nice ordinary command", []string{"nice", "--adjustment=-5", "fixture", "--token", "ordinary"}, []string{"nice", "--adjustment=-5", "fixture", "--token", "ordinary"}},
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
