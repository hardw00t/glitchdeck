package execrun

import (
	"slices"
	"testing"
)

func TestGD2419Fix2GtimeoutReportKeepsChildArgv(t *testing.T) {
	args := []string{"env", "MODE=test", "/opt/homebrew/bin/gtimeout", "5", "bash", "-c", "printf '%s' fixture-" + "password"}
	original := slices.Clone(args)
	want := []string{"env", "MODE=test", "/opt/homebrew/bin/gtimeout", "[redacted]", "[redacted]", "[redacted]", "[redacted]"}
	if got := RedactCommand(args); !slices.Equal(got, want) || !slices.Equal(args, original) {
		t.Fatal("gtimeout operands were published or child argv changed")
	}
}
