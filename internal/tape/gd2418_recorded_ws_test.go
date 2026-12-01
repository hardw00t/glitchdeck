package tape

import (
	"encoding/base64"
	"net/url"
	"testing"
)

func TestGD2418RecordedWebSocketBearerExport(t *testing.T) {
	secret := "opaque" + "-fixture"
	header := "Authorization: Bearer " + secret
	for _, tc := range []struct{ name, message string }{
		{"raw", header},
		{"percent", url.PathEscape(header)},
		{"base64", base64.StdEncoding.EncodeToString([]byte(header))},
		{"entity", "Authorization&#58; Bearer " + secret},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := Tape{Script: []Step{{WS: &WS{Path: "/ws", Messages: []string{tc.message}}}}}
			if _, err := PrepareExport(input, false); err == nil {
				t.Fatal("export accepted credential-bearing message")
			}
			out, err := PrepareExport(input, true)
			if err != nil || !out.Redacted || out.Script[0].WS.Messages[0] != "REDACTED" {
				t.Fatalf("export did not redact message: %v", err)
			}
		})
	}
}

func TestGD2418RecordedWebSocketOrdinaryTextExport(t *testing.T) {
	message := "Bearer opaque-fixture"
	input := Tape{Script: []Step{{WS: &WS{Path: "/ws", Messages: []string{message}}}}}
	out, err := PrepareExport(input, false)
	if err != nil || out.Script[0].WS.Messages[0] != message {
		t.Fatalf("ordinary message was not retained: %v", err)
	}
}
