package tape

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func TestGD249_V4_Base64JSONScreensNestedCredentials(t *testing.T) {
	credential := "sk_" + "live_" + strings.Repeat("A", 24)
	inner := base64.StdEncoding.EncodeToString([]byte(credential))
	for _, document := range []string{`{"value":"` + inner + `"}`, `["` + inner + `"]`, `"` + inner + `"`} {
		body := base64.StdEncoding.EncodeToString([]byte(document))
		in := Tape{Script: []Step{{HTTP: &HTTP{Body: body}}}}
		for _, redact := range []bool{false, true} {
			var blocked *ExportBlockedError
			if _, err := PrepareExport(in, redact); !errors.As(err, &blocked) || blocked.Kind != "stripe" {
				t.Fatal("nested encoded credential was not blocked")
			}
		}
	}
}
