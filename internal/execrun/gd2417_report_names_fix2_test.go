package execrun

import (
	"net/url"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/tape"
)

func TestGD2417ReportAssertionNames(t *testing.T) {
	secret := "gh" + "p_" + strings.Repeat("X", 36)
	encoded := "%67" + url.PathEscape(secret[1:])
	invalid := "bad\xffname"
	var e Envelope
	e.SetResults([]tape.Result{{Name: invalid, Failures: []string{"failed"}}, {Name: "normal", Failures: []string{"other"}}})
	if e.Assertions[0].Name != "[redacted]" || e.Diff[0] != "[redacted]: failed" || e.Diff[1] != "normal: other" {
		t.Fatalf("SetResults: %+v %+v", e.Assertions, e.Diff)
	}
	name := "prefix: " + encoded
	e = Envelope{Assertions: []Assertion{{Name: name}, {Name: "normal"}}, Diff: []string{name + ": failed", "normal: other", "unrelated: diagnostic"}}
	e.ScreenSigningOutput(nil)
	if e.Assertions[0].Name != "[redacted]" || e.Assertions[1].Name != "normal" || e.Diff[0] != "[redacted]: failed" || e.Diff[1] != "normal: other" || e.Diff[2] != "unrelated: diagnostic" {
		t.Fatalf("imported report: %+v %+v", e.Assertions, e.Diff)
	}
}
