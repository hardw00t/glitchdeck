package execrun

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/tape"
)

// Q2: report screening must not alter the child arguments.
func TestQ2ExecCommandRedaction(t *testing.T) {
	secret := "synthetic" + "credential"
	if os.Getenv("GD_Q2_CHILD") == "1" {
		for _, arg := range os.Args {
			if strings.Contains(arg, secret) {
				fmt.Print("child-received-value")
				return
			}
		}
		os.Exit(1)
	}
	t.Setenv("GD_Q2_CHILD", "1")
	args := []string{os.Args[0], "-test.run=^TestQ2ExecCommandRedaction$", "--", "-H", "Authorization: " + secret, "--header=X-Session: " + secret, "-HCookie: " + secret, "-u", secret, "--user=" + secret, "--oauth2-bearer", secret, "--password" + "=" + secret, "http://user:" + secret + "@127.0.0.1/", "http://127.0.0.1/?token=" + secret, "client_key=" + secret, "plain"}
	want := []string{args[0], args[1], args[2], "-H", "[redacted]", "[redacted]", "[redacted]", "-u", "[redacted]", "[redacted]", "--oauth2-bearer", "[redacted]", "[redacted]", "[redacted]", "[redacted]", "[redacted]", "plain"}
	r := Run(context.Background(), tape.Tape{Version: 2, Target: "demo"}, Options{Command: args, JSON: true, AllowZeroTraffic: true})
	if r.ExitCode != 0 || r.Exec == nil || !reflect.DeepEqual(r.Exec.Cmd, want) || !strings.Contains(r.Exec.StdoutTail, "child-received-value") {
		t.Fatal("command report or child arguments were incorrect")
	}
}

// Q2: credential forms are screened as whole arguments while safe arguments survive.
func TestQ2CommandCredentialForms(t *testing.T) {
	value := "example" + "credential"
	pattern := "gh" + "p_" + strings.Repeat("x", 24)
	cases := []struct {
		args []string
		want []string
	}{
		{[]string{"cmd", "--header", "X-API-Key: " + value}, []string{"cmd", "--header", "[redacted]"}},
		{[]string{"cmd", "--header=Set-Cookie: " + value}, []string{"cmd", "[redacted]"}},
		{[]string{"cmd", "-H", "Accept: text/plain"}, []string{"cmd", "-H", "Accept: text/plain"}},
		{[]string{"cmd", "-u" + value, "--password", value, "--oauth2-bearer=" + value}, []string{"cmd", "[redacted]", "--password", "[redacted]", "[redacted]"}},
		{[]string{"cmd", "https://127.0.0.1/?%61pi_key=" + value, "prefix" + pattern}, []string{"cmd", "[redacted]", "[redacted]"}},
		{[]string{"cmd", "--user-agent", "plain", "-H", "X-Cookie: diagnostic"}, []string{"cmd", "--user-agent", "plain", "-H", "X-Cookie: diagnostic"}},
		{[]string{"cmd", "//me:" + value + "@127.0.0.1", "https://me:%xx" + value + "@127.0.0.1"}, []string{"cmd", "[redacted]", "[redacted]"}},
		{[]string{"cmd", "https://127.0.0.1/keyboard?page=2"}, []string{"cmd", "https://127.0.0.1/keyboard?page=2"}},
	}
	for _, tc := range cases {
		if got := reportCommand(tc.args); !reflect.DeepEqual(got, tc.want) {
			t.Fatal("credential form was not screened")
		}
	}
}

// Q13: incomplete informational observation hides assertion mismatch values.
func TestQ13DirectAssertionInformationalOverflowHidesMismatch(t *testing.T) {
	value := "unobserved" + "credential"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for range 101 {
			w.WriteHeader(http.StatusEarlyHints)
		}
		fmt.Fprintf(w, `{"value":%q}`, value)
	}))
	defer server.Close()
	var sensitive signing.Sensitive
	doc := tape.Tape{Assertions: []tape.Assertion{{Direct: true, HTTPGet: "/", JSONEq: map[string]any{"value": "expected"}}}}
	result := assertions(context.Background(), doc, "", server.URL, "", nil, nil, func() *signing.Sensitive { return &sensitive })
	if len(result) != 1 || len(result[0].Failures) == 0 || strings.Contains(strings.Join(result[0].Failures, " "), value) {
		t.Fatal("incomplete observation exposed a mismatch")
	}
}

// Q13: informational headers seed an initially empty registry before response screening.
func TestQ13DirectAssertionObservesEarlyHeaders(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Stripe-Signature", "v1="+digest)
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Del("Stripe-Signature")
		fmt.Fprintf(w, `{"value":%q}`, digest)
	}))
	defer server.Close()
	var sensitive signing.Sensitive
	doc := tape.Tape{Assertions: []tape.Assertion{{Direct: true, HTTPGet: "/", JSONEq: map[string]any{"value": "expected"}}}}
	result := assertions(context.Background(), doc, "", server.URL, "", nil, nil, func() *signing.Sensitive { return &sensitive })
	if len(result) != 1 || len(result[0].Failures) == 0 || strings.Contains(strings.Join(result[0].Failures, " "), digest) || !sensitive.Active() {
		t.Fatal("early headers were not screened")
	}
}

// Q2: signed execution omits the command even when arguments are harmless.
func TestQ2SignedExecOmitsCommand(t *testing.T) {
	doc, err := tape.Decode(strings.NewReader("version: 2\ntarget: demo\nrules:\n  - id: signed\n    enabled: true\n    match: {path_prefix: /}\n    fault:\n      type: dup-webhook\n      params: {delay_ms: 0, replay_header: true, signing: {scheme: stripe, secret_env: GD_Q2_SECRET}}\n"))
	if err != nil || !doc.HasSigning() {
		t.Fatal("signed fixture was invalid")
	}
	r := Run(context.Background(), doc, Options{Command: []string{"true"}, JSON: true, AllowZeroTraffic: true})
	if r.Exec == nil || len(r.Exec.Cmd) != 0 {
		t.Fatal("signed command was reported")
	}
}
