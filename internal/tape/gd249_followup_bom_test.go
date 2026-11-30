package tape

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func TestGD249FollowupEncodedJSONBOM(t *testing.T) {
	for _, bom := range []string{"", "\xef\xbb\xbf"} {
		text := bom + `{"value":"\u0073k_live_` + strings.Repeat("A", 24) + `"}`
		body := `{"attachment":"` + base64.StdEncoding.EncodeToString([]byte(text)) + `"}`
		in := Tape{Cassettes: []Cassette{{Request: CassetteRequest{Method: "GET", Path: "/"}, Response: CassetteResponse{Status: 200, Headers: map[string]string{"Content-Type": "application/json"}, Body: body}}}}
		for _, redact := range []bool{false, true} {
			var blocked *ExportBlockedError
			if _, err := PrepareExport(in, redact); !errors.As(err, &blocked) || blocked.Kind != "stripe" {
				t.Fatal("encoded JSON credential was not blocked")
			}
		}
	}
}
