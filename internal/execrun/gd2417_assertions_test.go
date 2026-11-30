package execrun

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/tape"
)

func TestGD2417SetResultsScreensEncodedNames(t *testing.T) {
	secret := "gh" + "p_" + strings.Repeat("X", 36)
	encoded := base64.StdEncoding.EncodeToString([]byte(secret))
	var e Envelope
	e.SetResults([]tape.Result{
		{Name: encoded},
		{Name: encoded, Failures: []string{"mismatch"}},
		{Name: "ordinary", Failures: []string{"failure"}},
	})
	if len(e.Assertions) != 3 || e.Assertions[0].Name != "[redacted]" || !e.Assertions[0].Passed || e.Assertions[1].Name != "[redacted]" || e.Assertions[1].Passed || e.Assertions[2].Name != "ordinary" || len(e.Diff) != 2 || e.Diff[0] != "[redacted]: mismatch" || e.Diff[1] != "ordinary: failure" {
		t.Fatalf("unexpected assertions or diff: %+v %+v", e.Assertions, e.Diff)
	}
}
