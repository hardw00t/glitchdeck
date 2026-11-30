package tape

import (
	"strings"
	"testing"
)

func TestGD2416LabelPercentLayers(t *testing.T) {
	suffix := strings.Repeat("A1b2C3d4", 4)
	for _, label := range []string{
		"gh" + "p%255F" + suffix,
		"gh" + "p%25255F" + suffix,
		"stream%2525252Dreset",
		"%252D" + strings.Repeat(".", 3000),
	} {
		if !SensitiveLabel(nil, label) {
			t.Error("published a credential or a label beyond the percent-decoding budget")
		}
	}
	for _, label := range []string{"stream-reset", "checkout-500", "your-app-openai-sse-cassette", "stream%252Dreset"} {
		if SensitiveLabel(nil, label) {
			t.Errorf("redacted ordinary label %q", label)
		}
	}
}
