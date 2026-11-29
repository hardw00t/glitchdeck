package execrun

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/tape"
)

// S1: curl credential options are hidden without changing the input arguments.
func TestS1CurlCredentialOptions(t *testing.T) {
	value := strings.Repeat("z", 29)
	for _, flag := range []string{"--proxy-user", "-U", "--cookie", "-b", "--oauth2-bearer", "--aws-sigv4", "--cert", "-E"} {
		arg := value
		if flag == "--cert" || flag == "-E" {
			arg = "file:" + value
		}
		for _, args := range [][]string{{"curl", flag, arg}, {"curl", flag + "=" + arg}} {
			original := append([]string(nil), args...)
			got := reportCommand(args)
			if strings.Contains(strings.Join(got, " "), value) || !reflect.DeepEqual(args, original) {
				t.Fatal("credential option was exposed or input changed")
			}
		}
		if len(flag) == 2 && strings.Contains(strings.Join(reportCommand([]string{"curl", flag + arg}), " "), value) {
			t.Fatal("attached option was exposed")
		}
	}
	for _, args := range [][]string{{"curl", "--proxy-header", "Authorization: " + value}, {"curl", "--proxy-header=Authorization: " + value}} {
		if strings.Contains(strings.Join(reportCommand(args), " "), value) {
			t.Fatal("proxy header was exposed")
		}
	}
	if got := reportCommand([]string{"curl", "--cert", "file", "--proxy-header=Accept: text/plain"}); !reflect.DeepEqual(got, []string{"curl", "--cert", "file", "--proxy-header=Accept: text/plain"}) {
		t.Fatal("safe arguments changed")
	}
	for _, args := range [][]string{{"curl", "-sSb", value}, {"curl", "-fLU" + value}, {"wget", "-b", "--password", value}} {
		if strings.Contains(strings.Join(reportCommand(args), " "), value) {
			t.Fatal("grouped or overlapping credential options exposed a value")
		}
	}
}

// S2: disabled configured fresh keys protect reports even before activation.
func TestS2DisabledFreshRuleProtectsReports(t *testing.T) {
	value := strings.Repeat("q", 29)
	const env = "GD_S2_TEST_KEY"
	t.Setenv(env, value)
	rule := fault.Rule{Fault: fault.Fault{Type: "dup-webhook", Params: map[string]any{"signing": map[string]any{"scheme": "stripe", "secret_env": env}}}}
	for _, scheduled := range []bool{false, true} {
		doc := tape.Tape{Version: 2, Target: "demo"}
		if scheduled {
			doc.ConfigChanges = []tape.ConfigChange{{Rules: []fault.Rule{rule}}}
		} else {
			doc.Rules = []fault.Rule{rule}
		}
		r := Run(context.Background(), doc, Options{TapePath: value, JSON: true})
		if r.ExitCode != 2 || r.Tape != "[redacted]" {
			t.Fatal("disabled fresh key exposed")
		}
	}
}

// S7: late informational signatures protect subsequent assertion diagnostics.
func TestS7LateInformationalHeaderProtectsLaterAssertion(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/first" {
			for range 100 {
				w.WriteHeader(http.StatusEarlyHints)
			}
			w.Header().Set("Stripe-Signature", "v1="+digest)
			w.WriteHeader(http.StatusEarlyHints)
			w.Header().Del("Stripe-Signature")
			return
		}
		fmt.Fprintf(w, `{"value":%q}`, digest)
	}))
	defer server.Close()
	var sensitive signing.Sensitive
	doc := tape.Tape{Assertions: []tape.Assertion{{Direct: true, HTTPGet: "/first", ExpectStatus: 200}, {Direct: true, HTTPGet: "/second", JSONEq: map[string]any{"value": "expected"}}}}
	results := assertions(context.Background(), doc, "", server.URL, "", nil, nil, func() *signing.Sensitive { return &sensitive })
	if len(results) != 2 || len(results[0].Failures) != 0 || len(results[1].Failures) == 0 || strings.Contains(strings.Join(results[1].Failures, " "), digest) || !sensitive.Active() {
		t.Fatal("late signature did not protect later assertion")
	}
}
