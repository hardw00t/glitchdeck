package execrun

import (
	"reflect"
	"strings"
	"testing"
)

func TestGD249W7ShellClusteredOptions(t *testing.T) {
	for _, flags := range [][]string{{"-co", "pipefail"}, {"-cO", "extglob"}, {"-lc", "+o", "pipefail"}, {"+oc", "pipefail", "-c"}} {
		args := append([]string{"bash"}, flags...)
		args = append(args, "echo fixture-shell-private")
		original := append([]string(nil), args...)
		if strings.Contains(strings.Join(reportCommand(args), " "), "fixture-shell-private") || !reflect.DeepEqual(args, original) {
			t.Fatal("shell command exposed or argv changed")
		}
	}
}

func TestGD249W8EnvWrappedPrograms(t *testing.T) {
	for _, args := range [][]string{
		{"env", "SAFE=value", "bash", "-c", "echo fixture-env-private"},
		{"env", "-i", "-u", "OLD", "curl", "-x", "alice:fixture-env-private@127.0.0.1"},
		{"env", "-S", "bash -c 'echo fixture-env-private'"},
		{"env", "--split-string=bash -c echo fixture-env-private"},
		{"env", "-iS", "bash -c 'echo fixture-env-private'"},
		{"env", "-iu", "OLD", "bash", "-c", "echo fixture-env-private"},
		{"env", "--", "MODE=test", "bash", "-c", "echo fixture-env-private"},
		{"env", "-a", "alias", "bash", "-c", "echo fixture-env-private"},
	} {
		original := append([]string(nil), args...)
		if strings.Contains(strings.Join(reportCommand(args), " "), "fixture-env-private") || !reflect.DeepEqual(args, original) {
			t.Fatal("env-wrapped command exposed or argv changed")
		}
	}
}

func TestGD249W9CurlProxyAfterOperandOptions(t *testing.T) {
	for _, args := range [][]string{
		{"curl", "-A", "-H", "-x", "alice:fixture-proxy-private@127.0.0.1"},
		{"curl", "--user-agent", "--header", "--proxy", "alice:fixture-proxy-private@127.0.0.1"},
		{"curl", "--referer", "--cert", "-x", "alice:fixture-proxy-private@127.0.0.1"},
		{"curl", "-sA", "-H", "-x", "alice:fixture-proxy-private@127.0.0.1"},
	} {
		original := append([]string(nil), args...)
		if strings.Contains(strings.Join(reportCommand(args), " "), "fixture-proxy-private") || !reflect.DeepEqual(args, original) {
			t.Fatal("proxy credentials exposed or argv changed")
		}
	}
	args := []string{"curl", "-sA", "-H", "Authorization: fixture-public"}
	if !reflect.DeepEqual(reportCommand(args), args) {
		t.Fatal("an option consumed by curl was interpreted as a header flag")
	}
	for _, flag := range []string{"--output", "--dump-header"} {
		args := []string{"curl", flag, "-A", "-H", "Authorization: fixture-header-private"}
		if reportCommand(args)[4] != "[redacted]" {
			t.Fatal("an ambiguous curl operand prevented header screening")
		}
	}
}
