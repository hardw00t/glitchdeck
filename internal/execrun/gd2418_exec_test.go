package execrun

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestGD2418ShellReportArguments(t *testing.T) {
	for _, shell := range []string{"sh", "bash", "dash", "zsh", "ksh", "ksh93", "ash", "busybox sh", "busybox ash"} {
		for _, attached := range []bool{false, true} {
			prefix := strings.Fields(shell)
			args := append(append([]string(nil), prefix...), "-c", "private script", "private zero", "private argument")
			start := len(prefix) + 1
			if attached {
				args = append(append([]string(nil), prefix...), "-cprivate script", "private zero", "private argument")
				start = len(prefix)
			}
			original := append([]string(nil), args...)
			got := RedactCommand(args)
			for i := start; i < len(got); i++ {
				if got[i] != "[redacted]" {
					t.Errorf("%q: exposed argument %d: %q", args, i, got[i])
				}
			}
			if !reflect.DeepEqual(args, original) {
				t.Errorf("child arguments mutated: %q", args)
			}
		}
	}
}

func TestGD2418ShellReportClusteredOption(t *testing.T) {
	for _, flag := range []string{"-co", "-cO"} {
		args := []string{"bash", flag, "option", "script", "zero", "argument"}
		want := []string{"bash", flag, "option", "[redacted]", "[redacted]", "[redacted]"}
		if got := RedactCommand(args); !reflect.DeepEqual(got, want) {
			t.Errorf("cluster %s: got %q, want %q", flag, got, want)
		}
	}
}

func TestGD2418RetainedExecReportTokenFamilies(t *testing.T) {
	for _, token := range []string{"gl" + "pat-" + strings.Repeat("A", 24), "xo" + "xb-" + strings.Repeat("1", 12) + "-" + strings.Repeat("2", 12) + "-" + strings.Repeat("a", 24)} {
		e := Envelope{Exec: &Exec{StdoutTail: "output " + token, StdoutBytes: int64(len(token) + 7)}}
		e.ScreenSigningOutput(nil)
		data, err := json.Marshal(e)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), token) {
			t.Errorf("retained report exposes token: %s", data)
		}
	}
}
