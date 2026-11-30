package execrun

import (
	"encoding/base64"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/tape"
)

func TestGD2414ExecFaultAssertionScreensEncodedID(t *testing.T) {
	secret := "gh" + "p_" + strings.Repeat("X", 36)
	id := base64.RawStdEncoding.EncodeToString([]byte(secret))
	min := uint64(1)
	doc := tape.Tape{Version: 2, Target: "demo", Rules: []fault.Rule{{ID: id, Fault: fault.Fault{Type: "tcp-rst"}}},
		Expect: tape.Expect{Faults: []tape.FaultExpect{{Rule: id, MinApplied: &min}}}}
	r := Run(t.Context(), doc, Options{Command: []string{os.Args[0], "-test.run=^$"}, AllowZeroTraffic: true, JSON: true})
	if r.ExitCode != 1 || len(r.Assertions) != 1 || r.Assertions[0].Passed || len(r.Diff) != 1 {
		t.Fatal("expected a failed fault assertion and one diff")
	}
	if strings.Contains(r.Assertions[0].Name, id) || strings.Contains(r.Diff[0], id) {
		t.Fatal("fault assertion name or diff exposed the encoded credential")
	}
}

func TestGD2414ExecBasicAuthorizationTails(t *testing.T) {
	if os.Getenv("GD2414_BASIC_HELPER") == "1" {
		token := base64.StdEncoding.EncodeToString([]byte("fixture:" + "secret"))
		fmt.Fprintln(os.Stdout, "Authorization: Basic "+token)
		fmt.Fprintln(os.Stderr, "Proxy-Authorization: Basic "+token)
		os.Exit(0)
	}
	t.Setenv("GD2414_BASIC_HELPER", "1")
	r := Run(t.Context(), tape.Tape{Version: 2, Target: "demo"}, Options{Command: []string{os.Args[0], "-test.run=^TestGD2414ExecBasicAuthorizationTails$"}, AllowZeroTraffic: true, JSON: true})
	if r.ExitCode != 0 || r.Exec == nil || r.Exec.StdoutBytes == 0 || r.Exec.StderrBytes == 0 {
		t.Fatal("expected both child streams to be captured")
	}
	if r.Exec.StdoutTail != "" || r.Exec.StderrTail != "" {
		t.Fatal("report retained Basic authorization credentials")
	}
}
