package tape

import (
	"errors"
	"testing"
)

func TestGD2414JSONRecordExport(t *testing.T) {
	secret := "fixture-" + "opaque"
	for _, tc := range []struct {
		name, media, body string
		blocked           bool
	}{
		{"ndjson trailing garbage", "application/x-ndjson", "{\"note\":\"ok\"}\n{\"password\":\"" + secret + "\"} garbage\n", true},
		{"ndjson truncated", "application/x-ndjson", "{\"note\":\"ok\"}\n{\"password\":\"" + secret + "\"\n", true},
		{"ndjson misplaced BOM", "application/x-ndjson", "{\"note\":\"ok\"}\n\ufeff\n", true},
		{"sequence trailing garbage", "application/json-seq", "\x1e{\"note\":\"ok\"}\n\x1e{\"password\":\"" + secret + "\"} garbage\n", true},
		{"sequence truncated", "application/json-seq", "\x1e{\"note\":\"ok\"}\n\x1e{\"password\":\"" + secret + "\"\n", true},
		{"sequence possibly clipped number", "application/json-seq", "\x1e42", true},
		{"ndjson ordinary", "application/x-ndjson", "\n{\"note\":\"ok\"}\r\n42\n", false},
		{"sequence ordinary", "application/json-seq", "\x1e{\"note\":\"ok\"}\n\x1e[1,2]\n\x1e42\n", false},
		{"declared json ordinary", "application/json", `{"note":"ok"}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, redact := range []bool{false, true} {
				input := Tape{Script: []Step{{HTTP: &HTTP{Headers: map[string]string{"Content-Type": tc.media}, Body: tc.body}}}}
				got, err := PrepareExport(input, redact)
				if tc.blocked {
					var blocked *ExportBlockedError
					if !errors.As(err, &blocked) {
						t.Errorf("redact=%t: expected export block, got %v", redact, err)
					}
				} else if err != nil || got.Script[0].HTTP.Body != tc.body {
					t.Errorf("redact=%t: ordinary body not preserved: %v", redact, err)
				}
			}
		})
	}
}
