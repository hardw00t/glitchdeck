package tape

import (
	"errors"
	"testing"
)

func TestGD2415SocketIOExport(t *testing.T) {
	for _, message := range []string{
		`40{"token":"opaque"}`, `40/ns,{"token":"opaque"}`, `42/ns,7["auth",{"token":"opaque"}]`,
		`40/ns?private_token=opaque,`, `40/ns?%70rivate_token=opaque,{"message":"ordinary"}`,
		`40/ns?private_token=REDACTED,`,
	} {
		input := Tape{Script: []Step{{WS: &WS{Messages: []string{message}}}}}
		for _, redact := range []bool{false, true} {
			_, err := PrepareExport(input, redact)
			var blocked *ExportBlockedError
			if !errors.As(err, &blocked) || blocked.Kind != "credential_form" {
				t.Errorf("redact=%v: expected credential block, got %v", redact, err)
			}
		}
	}
	const ordinary = `40/ns?keep=ordinary&private_token=,{"message":"ordinary"}`
	input := Tape{Script: []Step{{WS: &WS{Messages: []string{ordinary}}}}}
	out, err := PrepareExport(input, false)
	if err != nil || out.Script[0].WS.Messages[0] != ordinary {
		t.Fatalf("ordinary packet changed: %v", err)
	}
}

func TestGD2415HeaderExport(t *testing.T) {
	for _, name := range []string{"X-Goog-Encryption-Key", "X-Goog-Copy-Source-Encryption-Key", "X-Ms-Encryption-Key"} {
		input := Tape{Script: []Step{{HTTP: &HTTP{Headers: map[string]string{name: "opaque"}}}}}
		if _, err := PrepareExport(input, false); err == nil {
			t.Errorf("export accepted %s", name)
		}
	}
	input := Tape{Cassettes: []Cassette{{Response: CassetteResponse{Headers: map[string]string{"Content-Type": "application/json"}, Body: `{"Authorization":["Basic ` + "dXNlcjpwYXNz" + `"]}`}}}}
	if _, err := PrepareExport(input, false); err == nil {
		t.Fatal("export accepted diagnostic header body")
	}
}
