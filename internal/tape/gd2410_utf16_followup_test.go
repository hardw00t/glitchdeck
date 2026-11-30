package tape

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

func TestGD2410EncodedUTF16XMLAndFolding(t *testing.T) {
	credential := "fixture-" + strings.Repeat("A", 36)
	t.Setenv("GD2410_UTF16_XML_FIXTURE", credential)
	registry := new(signing.Sensitive)
	(signing.Config{SecretEnv: "GD2410_UTF16_XML_FIXTURE"}).ObserveSecret(registry)
	for _, order := range []utf16Order{binary.LittleEndian, binary.BigEndian} {
		encode := func(text string) string {
			data := order.AppendUint16(nil, 0xfeff)
			for _, r := range text {
				data = order.AppendUint16(data, uint16(r))
			}
			return base64.StdEncoding.EncodeToString(data)
		}
		for _, tc := range []struct {
			text    string
			blocked bool
		}{
			{`<root>&#102;` + credential[1:] + `</root>`, true},
			{`<root>` + strings.Repeat("ordinary ", 8) + `</root>`, false},
		} {
			encoded := encode(tc.text)
			for _, body := range []string{encoded, encoded[:76] + "\r\n" + encoded[76:]} {
				doc := Tape{signingSensitive: registry, Cassettes: []Cassette{{
					Request:  CassetteRequest{Method: "GET", Path: "/"},
					Response: CassetteResponse{Status: 200, Headers: map[string]string{"Content-Type": "text/plain"}, Body: body},
				}}}
				for _, redact := range []bool{false, true} {
					_, err := PrepareExport(doc, redact)
					var blocked *ExportBlockedError
					if tc.blocked && (!errors.As(err, &blocked) || blocked.Kind != "signing_material" && blocked.Kind != "unscannable_xml_entity") || !tc.blocked && err != nil {
						t.Errorf("order %v redact %v blocked %v: %v", order, redact, tc.blocked, err)
					}
				}
			}
		}
	}
}
