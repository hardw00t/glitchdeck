package execrun

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/tape"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestGD249ShellCommandReportRedactsWithoutMutating(t *testing.T) {
	for _, flags := range [][]string{{"bash", "-c"}, {"/bin/sh", "-lc"}, {"bash", "-c", "--"}, {"bash", "--norc", "-c", "-l"}, {"bash", "--rcfile", "/tmp/fixture", "-lc"}} {
		args := append(flags, "curl --user alice:fixture-password https://192.0.2.1")
		original := append([]string(nil), args...)
		got := reportCommand(args)
		if got[len(got)-1] != "[redacted]" || !reflect.DeepEqual(args, original) {
			t.Fatal("shell report did not redact command or mutated input")
		}
	}
	args := []string{"bash", "script.sh", "ordinary argument"}
	if !reflect.DeepEqual(reportCommand(args), args) {
		t.Fatal("ordinary shell arguments changed")
	}
}

func TestGD249SchemelessProxyCredentials(t *testing.T) {
	for _, args := range [][]string{
		{"curl", "--proxy", "alice:fixture-password@127.0.0.1:8080"},
		{"curl", "--proxy=alice:fixture-password@127.0.0.1:8080"},
		{"curl", "-x", "alice:fixture-password@127.0.0.1:8080"},
		{"curl", "-xalice:fixture-password@127.0.0.1:8080"},
		{"client", "--proxy=alice:fixture-password@127.0.0.1:8080"},
		{"curl", "-Ox", "alice:fixture-password@127.0.0.1:8080"},
		{"curl", "-Oxalice:fixture-password@127.0.0.1:8080"},
		{"curl", "-sxalice:fixture-password@127.0.0.1:8080"},
	} {
		original := append([]string(nil), args...)
		if strings.Contains(strings.Join(reportCommand(args), " "), "fixture-password") || !reflect.DeepEqual(args, original) {
			t.Fatal("proxy credentials exposed or input mutated")
		}
	}
	args := []string{"curl", "--proxy", "127.0.0.1:8080", "--cert", "-x", "-d@body.txt", "--proxy-cert", "file"}
	want := []string{"curl", "--proxy", "127.0.0.1:8080", "--cert", "-x", "[redacted]", "--proxy-cert", "file"}
	if !reflect.DeepEqual(reportCommand(args), want) {
		t.Fatal("ambiguous proxy operand or benign certificate was handled incorrectly")
	}
}

func TestGD249RedactedPathKeepsPrivateAssertionMatch(t *testing.T) {
	const path = "/fixture.Service/Call?access_token=fake-token"
	want := 14
	tp := tape.Tape{
		Script:     []tape.Step{{Name: "grpc", GRPC: &tape.GRPC{Path: path}}},
		Assertions: []tape.Assertion{{GRPCStep: "grpc", ExpectGRPCStatus: &want}},
	}
	evidence := newAssertionEvidence(tp)
	evidence.admit(1, "POST", path, "")
	event := telemetry.Event{Type: "http_req", Data: json.RawMessage(`{"seq":1,"method":"POST","path":"/fixture.Service/Call?access_token=REDACTED","status":200}`)}
	evidence.observe(event)
	evidence.observe(telemetry.Event{Type: "grpc_call", Data: json.RawMessage(`{"seq":1,"grpc_status":14}`)})
	if r := observedAssertion(tp.Assertions[0], tp, evidence.history()); len(r.Failures) != 0 {
		t.Fatal("public path redaction broke the private assertion match")
	}
	if strings.Contains(string(event.Data), "fake-token") {
		t.Fatal("private assertion exposed the original path in the public event")
	}
}
