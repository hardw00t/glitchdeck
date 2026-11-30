package execrun

import (
	"reflect"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/proxy"
)

func TestGD2413ReportCommandFragmentCredentials(t *testing.T) {
	secret := "fixture" + "-private"
	args := []string{"curl", "http://127.0.0.1/path#access_token=" + secret}
	original := append([]string(nil), args...)
	if got := reportCommand(args); !reflect.DeepEqual(got, []string{"curl", "[redacted]"}) {
		t.Fatalf("fragment credential exposed: %q", got)
	}
	if !reflect.DeepEqual(args, original) {
		t.Fatal("report mutated child arguments")
	}
}

func TestGD2413ReportCommandShells(t *testing.T) {
	secret := "fixture" + "-private"
	for _, command := range [][]string{
		{"dash", "-c"}, {"zsh", "-c"}, {"ksh", "-c"}, {"ash", "-c"},
		{"dash.exe", "-c"}, {"zsh", "--emulate", "sh", "-c"},
	} {
		args := append(command, "echo "+secret)
		if got := reportCommand(args); got[len(got)-1] != "[redacted]" {
			t.Errorf("%s command exposed: %q", command[0], got)
		}
	}
}

func TestGD2413AppliedFaultRuleIDScreening(t *testing.T) {
	secret := "sk_test_" + "fixture123"
	faults := []proxy.AppliedFault{{RuleID: secret, Type: "delay", Count: 2}, {RuleID: "ordinary", Type: "delay", Count: 1}}
	var envelope Envelope
	envelope.SetAppliedFaults(faults)
	if got := envelope.FaultsTriggered[0].(map[string]any)["rule_id"]; got != "[redacted]" {
		t.Errorf("credential rule ID exposed: %v", got)
	}
	if got := envelope.FaultsTriggered[1].(map[string]any)["rule_id"]; got != "ordinary" {
		t.Errorf("ordinary rule ID changed: %v", got)
	}
	if faults[0].RuleID != secret {
		t.Fatal("internal rule ID mutated")
	}
}
