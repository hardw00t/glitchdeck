package tape

import (
	"encoding/base64"
	"testing"
)

func TestGD2415SensitiveBase64NamedHeader(t *testing.T) {
	for _, name := range []string{"X-Token-Base64", "X-Secret-B64"} {
		for _, redact := range []bool{false, true} {
			input := Tape{Script: []Step{{HTTP: &HTTP{Headers: map[string]string{name: base64.StdEncoding.EncodeToString([]byte("opaque password"))}}}}}
			got, err := PrepareExport(input, redact)
			if !redact && err == nil {
				t.Errorf("%s accepted", name)
			}
			if redact && (err != nil || got.Script[0].HTTP.Headers[name] != "REDACTED") {
				t.Errorf("%s redaction: %v", name, err)
			}
		}
	}
}

func TestGD2415SSEEncodedJSONMembers(t *testing.T) {
	for _, name := range []string{"id", "event"} {
		for _, value := range []string{`%7B%22sessionToken%22%3A123%7D`, `%257B%2522password%2522%253A%2522opaque%2522%257D`, `%7B%22password%22%3A%22x%25oops%22%7D`} {
			for _, redact := range []bool{false, true} {
				if _, _, err := scanBodyText(name+": "+value+"\n\n", "text/event-stream", "$.body", redact); err == nil {
					t.Errorf("%s %s redact=%v accepted", name, value, redact)
				}
			}
		}
	}
	for _, value := range []string{`%7B%22max_tokens%22%3A123%7D`, `status%20ok`} {
		if _, _, err := scanBodyText("id: "+value+"\n\n", "text/event-stream", "$.body", false); err != nil {
			t.Errorf("ordinary value %s: %v", value, err)
		}
	}
}

func TestGD2415AssertionNumericCredentialNames(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value any
		want  bool
	}{
		{"sessionToken", 123, true}, {"max_tokens", 123, false}, {"totalTokens", 123, false}, {"token_count", 123, false}, {"sessionToken", "", false}, {"max_tokens", "opaque", true},
		{"promptTokenCount", 123, false}, {"X-Auth-Tokens", 123, true}, {"access_tokens", []string{"opaque"}, true},
	} {
		for _, eq := range []map[string]any{{"usage." + tc.name: tc.value}, {"usage": map[string]any{tc.name: tc.value}}} {
			_, err := PrepareExport(Tape{Assertions: []Assertion{{JSONEq: eq}}}, false)
			if (err != nil) != tc.want {
				t.Errorf("%s: blocked = %v, want %v (%v)", tc.name, err != nil, tc.want, err)
			}
		}
	}
}
