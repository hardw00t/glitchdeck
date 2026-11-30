package tape

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func TestGD2414BasicCredentialExport(t *testing.T) {
	token := base64.StdEncoding.EncodeToString([]byte("fixture:" + "secret!"))
	for _, body := range []string{"prefix (Authorization: Basic " + token + ") suffix", "Proxy-Authorization: Basic " + token + "\n"} {
		for _, redact := range []bool{false, true} {
			got, _, err := scanBodyText(body, "text/plain", "$.body", redact)
			var blocked *ExportBlockedError
			if !errors.As(err, &blocked) && (strings.Contains(got, token) || !redact) {
				t.Errorf("redact=%t: credential escaped export", redact)
			}
			if err != nil && (!errors.As(err, &blocked) || blocked.Kind != "basic_auth") {
				t.Errorf("redact=%t: unexpected error %v", redact, err)
			}
			_, err = PrepareExport(Tape{Script: []Step{{HTTP: &HTTP{Headers: map[string]string{"Content-Type": "text/plain"}, Body: body}}}}, redact)
			if !errors.As(err, &blocked) || blocked.Kind != "basic_auth" {
				t.Errorf("redact=%t: expected Basic export block, got %v", redact, err)
			}
		}
	}
}

func TestGD2414AdditionalJSONRecordMedia(t *testing.T) {
	for _, media := range []string{"text/x-ndjson", "application/jsonl", "application/x-jsonlines"} {
		for _, body := range []string{"{\"note\":\"ok\"}\n{\"password\":\"" + "fixture-" + "secret\"}\n", "{\"note\":\"ok\"}\n{broken}\n"} {
			for _, redact := range []bool{false, true} {
				_, _, err := scanBodyText(body, media, "$.body", redact)
				var blocked *ExportBlockedError
				if !errors.As(err, &blocked) {
					t.Errorf("%s redact=%t: expected export block, got %v", media, redact, err)
				}
			}
		}
		body := "{\"note\":\"ok\"}\n42\n"
		got, changed, err := scanBodyText(body, media, "$.body", true)
		if err != nil || changed || got != body {
			t.Errorf("%s: valid records not preserved: %v", media, err)
		}
	}
}
