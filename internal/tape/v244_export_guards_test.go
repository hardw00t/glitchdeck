package tape

import (
	"errors"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

func TestProtectedJavaScriptExport(t *testing.T) {
	body := `const key = "local-\x6b` + strings.Repeat("k", 23) + `";`
	for _, media := range []string{"application/javascript", "text/javascript", "application/ecmascript", "text/ecmascript", "application/x-javascript", "application/example+javascript"} {
		doc := Tape{Script: []Step{{HTTP: &HTTP{Signing: &signing.Config{Mode: "preserve"}}}}, Cassettes: []Cassette{{Response: CassetteResponse{Status: 200, Headers: map[string]string{"Content-Type": media}, Body: body}}}}
		var blocked *ExportBlockedError
		if _, err := PrepareExport(doc, false); !errors.As(err, &blocked) || blocked.Kind != "unscannable_encoding" {
			t.Errorf("protected JavaScript was not blocked for %s", media)
		}
		clean, err := PrepareExport(doc, true)
		if err != nil || clean.Cassettes[0].Response.Body != "REDACTED" {
			t.Errorf("protected JavaScript was not replaced for %s", media)
		}
	}
}

func TestProtectedXMLMarkupExport(t *testing.T) {
	for _, media := range []string{"application/xml", "text/xml", "application/example+xml", "text/plain", ""} {
		for _, body := range []string{`<x><![CDATA[local-]]>value</x>`, `<x>local&#45;value</x>`, `<x>local&amp;value</x>`, `<x>local<!-- gap -->value</x>`} {
			var headers map[string]string
			if media != "" {
				headers = map[string]string{"Content-Type": media}
			}
			doc := Tape{Script: []Step{{HTTP: &HTTP{Signing: &signing.Config{Mode: "preserve"}}}}, Cassettes: []Cassette{{Response: CassetteResponse{Status: 200, Headers: headers, Body: body}}}}
			var blocked *ExportBlockedError
			if _, err := PrepareExport(doc, false); !errors.As(err, &blocked) || blocked.Kind != "unscannable_xml_entity" {
				t.Errorf("protected XML markup was not blocked for %q", media)
			}
			clean, err := PrepareExport(doc, true)
			if err != nil || clean.Cassettes[0].Response.Body != "REDACTED" {
				t.Errorf("protected XML markup was not replaced for %q", media)
			}
		}
	}
	body := `<x>local<!-- gap -->value</x>`
	encoded := "\xff\xfe"
	for _, c := range []byte(body) {
		encoded += string([]byte{c, 0})
	}
	doc := Tape{Script: []Step{{HTTP: &HTTP{Signing: &signing.Config{Mode: "preserve"}}}}, Cassettes: []Cassette{{Response: CassetteResponse{Status: 200, Headers: map[string]string{"Content-Type": "text/plain; charset=utf-16"}, Body: encoded}}}}
	var blocked *ExportBlockedError
	if _, err := PrepareExport(doc, false); !errors.As(err, &blocked) || blocked.Kind != "unscannable_xml_entity" {
		t.Error("protected UTF-16 XML markup was not blocked")
	}
}
