package tape

import (
	"errors"
	"strings"
	"testing"
)

func TestGD2418Fix2GitLabDeployTokenExport(t *testing.T) {
	token := "gl" + "dt-" + "1234567890abcdefghij"
	input := Tape{Script: []Step{{HTTP: &HTTP{Headers: map[string]string{"Content-Type": "text/plain"}, Body: "deployment credential: " + token}}}}
	for _, redact := range []bool{false, true} {
		out, err := PrepareExport(input, redact)
		var blocked *ExportBlockedError
		if !redact {
			if !errors.As(err, &blocked) {
				t.Error("unredacted deploy token was accepted")
			}
		} else if err != nil {
			if !errors.As(err, &blocked) {
				t.Errorf("unexpected export error: %v", err)
			}
		} else if strings.Contains(out.Script[0].HTTP.Body, token) {
			t.Error("deploy token escaped redacted export")
		}
	}
}
