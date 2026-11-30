package execrun

import (
	"encoding/base64"
	"reflect"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/signing"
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
	secret := "sk_" + "test_" + "fixture123"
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

func TestGD2413AppliedFaultEncodedRuleIDScreening(t *testing.T) {
	faults := []proxy.AppliedFault{
		{RuleID: "c2tfdGVz" + "dF9maXh0dXJlMTIz", Type: "delay", Count: 1},
		{RuleID: "ordinary", Type: "delay", Count: 3},
	}
	var envelope Envelope
	envelope.SetAppliedFaults(faults)
	if got := envelope.FaultsTriggered[0].(map[string]any)["rule_id"]; got != "[redacted]" {
		t.Errorf("base64 credential rule ID exposed: %v", got)
	}
	if got := envelope.FaultsTriggered[1].(map[string]any)["rule_id"]; got != "ordinary" {
		t.Errorf("ordinary rule ID changed: %v", got)
	}
	if envelope.Summary.FaultsTriggered != 4 || faults[0].RuleID != "c2tfdGVz"+"dF9maXh0dXJlMTIz" {
		t.Fatal("fault accounting or original ID changed")
	}
}

func TestGD2413AppliedFaultEncodedRegisteredID(t *testing.T) {
	secret := "fixture-" + "opaque-fault-label"
	t.Setenv("GD2413_REPORT_FAULT_KEY", secret)
	registry := new(signing.Sensitive)
	(signing.Config{SecretEnv: "GD2413_REPORT_FAULT_KEY"}).ObserveSecret(registry)
	id := base64.RawURLEncoding.EncodeToString([]byte(secret))
	faults := []proxy.AppliedFault{{RuleID: id, Type: "delay", Count: 1}}
	var envelope Envelope
	envelope.SetAppliedFaults(faults)
	envelope.ScreenSigningOutput(registry)
	if envelope.FaultsTriggered[0].(map[string]any)["rule_id"] != "[redacted]" || faults[0].RuleID != id {
		t.Fatal("report exposed an encoded registry match or mutated the accounting ID")
	}
}

func TestGD2413BusyboxShellCommandRedaction(t *testing.T) {
	secret := "fixture" + "-private"
	for _, prefix := range [][]string{
		{"busybox", "sh", "-c"},
		{"/bin/busybox", "ash", "-lc"},
		{"busybox.exe", "sh", "-co", "pipefail"},
		{"env", "-i", "MODE=test", "busybox", "ash", "-c"},
	} {
		args := append(append([]string(nil), prefix...), "echo "+secret)
		original := append([]string(nil), args...)
		want := append(append([]string(nil), prefix...), "[redacted]")
		if got := reportCommand(args); !reflect.DeepEqual(got, want) || !reflect.DeepEqual(args, original) {
			t.Errorf("got %q, want %q; original argv %q", got, want, args)
		}
	}
	args := []string{"busybox", "echo", "ordinary"}
	if got := reportCommand(args); !reflect.DeepEqual(got, args) {
		t.Errorf("non-shell applet changed: %q", got)
	}
}
