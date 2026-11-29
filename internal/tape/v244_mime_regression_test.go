package tape

import (
	"errors"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

func TestProtectedJavaScriptMIMEAliases(t *testing.T) {
	for _, media := range []string{"application/ecmascript", "application/javascript", "application/x-ecmascript", "application/x-javascript", "text/ecmascript", "text/javascript", "text/javascript1.0", "text/javascript1.1", "text/javascript1.2", "text/javascript1.3", "text/javascript1.4", "text/javascript1.5", "text/jscript", "text/livescript", "text/x-ecmascript", "text/x-javascript"} {
		doc := Tape{Script: []Step{{HTTP: &HTTP{Signing: &signing.Config{Mode: "preserve"}}}}, Cassettes: []Cassette{{Response: CassetteResponse{Status: 200, Headers: map[string]string{"Content-Type": media}, Body: `const value = "syn` + `thetic";`}}}}
		var blocked *ExportBlockedError
		if _, err := PrepareExport(doc, false); !errors.As(err, &blocked) || blocked.Kind != "unscannable_encoding" {
			t.Errorf("JavaScript MIME alias not blocked: %s", media)
		}
	}
}

func TestProtectedXMLHeuristicRequiresMarkupAndReference(t *testing.T) {
	for _, tc := range []struct {
		media, body string
		blocked     bool
	}{
		{"text/plain", "< 5 && 3 > 2", false},
		{"text/plain", "<root>fish & chips</root>", false},
		{"text/plain", "<root>syn&custom;thetic</root>", true},
		{"text/plain", "<!-- prolog --><root><![CDATA[syn]]>thetic</root>", true},
		{"application/xml", "syn&custom·name;thetic", true},
		{"text/plain", "<?xml version='1.0'?><root>syn&#45;thetic</root>", true},
		{"application/xml", "syn&custom;thetic", true},
		{"text/plain", "<root><![CDATA[syn]]>thetic</root>", true},
		{"text/plain", "<root>syn<!-- gap -->thetic</root>", true},
	} {
		doc := Tape{Script: []Step{{HTTP: &HTTP{Signing: &signing.Config{Mode: "preserve"}}}}, Cassettes: []Cassette{{Response: CassetteResponse{Status: 200, Headers: map[string]string{"Content-Type": tc.media}, Body: tc.body}}}}
		_, err := PrepareExport(doc, false)
		var blocked *ExportBlockedError
		got := errors.As(err, &blocked) && blocked.Kind == "unscannable_xml_entity"
		if got != tc.blocked || !tc.blocked && err != nil {
			t.Errorf("unexpected XML screening for media %s", tc.media)
		}
	}
}
