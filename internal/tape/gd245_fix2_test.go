package tape

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

func markupExport(media, body string) Tape {
	return Tape{Script: []Step{{HTTP: &HTTP{Body: body, Headers: map[string]string{"Content-Type": media}}}}}
}

// P3: srcdoc is a separate document and is not safe for protected export.
func TestGD245Fix2P3Srcdoc(t *testing.T) {
	doc := markupExport("text/html", `<div SrCdOc="&lt;script&gt;go()&lt;/script&gt;"></div>`)
	if _, err := PrepareExport(doc, false); err != nil {
		t.Fatal("unsigned markup policy changed")
	}
	doc.Script[0].HTTP.Signing = &signing.Config{Mode: "preserve"}
	if _, err := PrepareExport(doc, true); err == nil {
		t.Fatal("protected srcdoc was not blocked")
	}
}

// P4: use resolved XML element and attribute names, and reject incomplete scans.
func TestGD245Fix2P4XMLMarkup(t *testing.T) {
	for _, tc := range []struct {
		name, media, body string
		blocked           bool
	}{
		{"namespace", "application/xhtml+xml", `<html xmlns:π="urn:fixture"><π:script>go()</π:script></html>`, true},
		{"attribute", "application/xhtml+xml", `<html xmlns:π="urn:fixture"><div π:srcdoc="nested"/></html>`, true},
		{"url", "application/xhtml+xml", `<html xmlns:π="urn:fixture"><a π:href="JaVaScRiPt:go()"/></html>`, true},
		{"malformed", "application/xhtml+xml", `<html><p></html>`, true},
		{"trailing document", "application/example+xml", `<first/><second/>`, true},
		{"nesting limit", "application/example+xml", strings.Repeat("<x>", 257) + strings.Repeat("</x>", 257), true},
		{"ordinary", "application/xhtml+xml", `<html xmlns:π="urn:fixture"><π:section title="srcdoc"/></html>`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := markupExport(tc.media, tc.body)
			if _, err := PrepareExport(doc, false); err != nil {
				t.Fatal("unsigned XML policy changed")
			}
			doc.Script[0].HTTP.Signing = &signing.Config{Mode: "preserve"}
			for _, redact := range []bool{false, true} {
				_, err := PrepareExport(doc, redact)
				var blocked *ExportBlockedError
				if tc.blocked && !errors.As(err, &blocked) || !tc.blocked && err != nil {
					t.Errorf("unexpected XML export result (redact=%t)", redact)
				}
			}
		})
	}
}

// P5: folded base64 must be screened, including decoded JSON escapes.
func TestGD245Fix2P5FoldedBase64(t *testing.T) {
	key := strings.Repeat("coded-fixture-", 2)
	t.Setenv("GD245_FOLDED_KEY", key)
	var registry signing.Sensitive
	(signing.Config{SecretEnv: "GD245_FOLDED_KEY"}).ObserveSecret(&registry)
	encoded := base64.StdEncoding.EncodeToString([]byte(key))
	for _, tc := range []struct{ media, prefix, whitespace, suffix string }{
		{"text/plain", "", " \t\r\n\f", ""},
		{"application/json", `{"blob":"`, ` \u0020\t\u0009\r\n\f`, `"}`},
	} {
		doc := markupExport(tc.media, tc.prefix+encoded[:5]+tc.whitespace+encoded[5:]+tc.suffix)
		if _, err := PrepareExport(doc, false); err != nil {
			t.Fatal("unsigned folded base64 was blocked")
		}
		for _, redact := range []bool{false, true} {
			var blocked *ExportBlockedError
			if _, err := PrepareExport(doc.WithSigningProtection(&registry), redact); !errors.As(err, &blocked) || blocked.Kind != "signing_material" {
				t.Errorf("folded base64 not blocked for %s, redact=%t", tc.media, redact)
			}
		}
	}
}
