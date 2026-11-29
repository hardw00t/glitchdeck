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

func TestGD247_R4_CommandPasswordOptions(t *testing.T) {
	value := strings.Join([]string{"plain", "credential"}, "-")
	for _, tc := range []struct{ program, flag string }{
		{"curl", "--pass"}, {"curl", "--proxy-pass"}, {"wget", "--http-password"}, {"wget", "--password"}, {"wget", "--proxy-password"}, {"wget", "--ftp-password"},
	} {
		for _, joined := range []bool{false, true} {
			args := []string{tc.program, tc.flag, value, "https://example.com"}
			if joined {
				args = []string{tc.program, tc.flag + "=" + value, "https://example.com"}
			}
			original := append([]string(nil), args...)
			got := reportCommand(args)
			if strings.Contains(strings.Join(got, " "), value) {
				t.Errorf("%s %s joined=%v leaked", tc.program, tc.flag, joined)
			}
			if !reflect.DeepEqual(args, original) {
				t.Errorf("%s %s joined=%v changed child arguments", tc.program, tc.flag, joined)
			}
		}
	}
}

func TestGD247_R5_ReportTailPatternsWithoutRegistry(t *testing.T) {
	credential := strings.Join([]string{"AK", "IA", strings.Repeat("A", 16)}, "")
	for _, registry := range []*signing.Sensitive{nil, {}} {
		x := &Exec{StdoutTail: "before " + credential, StderrTail: credential + " after", StdoutBytes: 27, StderrBytes: 26}
		e := Envelope{Exec: x}
		e.ScreenSigningOutput(registry)
		if x.StdoutTail != "" || x.StderrTail != "" || !x.StdoutTruncated || !x.StderrTruncated {
			t.Error("credential-bearing report tails were not suppressed")
		}
	}
}

func TestGD247_RN_ExecAssertionCredentialPatterns(t *testing.T) {
	actual := strings.Join([]string{"AK", "IA", strings.Repeat("A", 16)}, "")
	expected := strings.Join([]string{"AK", "IA", strings.Repeat("B", 16)}, "")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintf(w, `{"actual":%q,"expected":"ordinary","safe":"first"}`, actual)
	}))
	defer server.Close()
	doc := tape.Tape{Version: 2, Target: server.URL, Assertions: []tape.Assertion{{Direct: true, HTTPGet: "/", JSONEq: map[string]any{"actual": "ordinary", "expected": expected, "safe": "second"}}}}
	result := Run(context.Background(), doc, Options{Command: []string{os.Args[0], "-test.run=^$"}, JSON: true, AllowZeroTraffic: true})
	if len(result.Assertions) != 1 || len(result.Assertions[0].Failures) == 0 {
		t.Fatal("expected assertion mismatches")
	}
	failures := strings.Join(result.Assertions[0].Failures, " ")
	if strings.Contains(failures, actual) || strings.Contains(failures, expected) {
		t.Fatal("assertion mismatch exposed a credential")
	}
	if !strings.Contains(failures, "first") || !strings.Contains(failures, "second") {
		t.Fatal("ordinary mismatch diagnostics were lost")
	}
}
