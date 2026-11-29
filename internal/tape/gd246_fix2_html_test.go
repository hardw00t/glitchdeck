package tape

import (
	"net/http"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

// S3: decoded text split across elements must be screened in both joined views.
func TestGD246Fix2HTMLSplitSigningMaterial(t *testing.T) {
	for _, secret := range []string{"local:" + strings.Repeat("Z", 24), "local " + strings.Repeat("Z", 24)} {
		t.Setenv("GD246_FIX2_HTML_KEY", secret)
		var sensitive signing.Sensitive
		if !(signing.Config{SecretEnv: "GD246_FIX2_HTML_KEY"}).Apply(http.Header{}, nil, &sensitive) {
			t.Fatal("test key unavailable")
		}
		left, right := secret[:len("local")], secret[len("local"):]
		if right[0] == ' ' {
			right = right[1:]
		} else {
			right = "&colon;" + right[1:]
		}
		body := "<p>" + left + "</p><p>" + right + "</p>"
		in := (Tape{Script: []Step{{HTTP: &HTTP{Body: body, Headers: map[string]string{"Content-Type": "text/html"}}}}}).WithSigningProtection(&sensitive)
		for _, redact := range []bool{false, true} {
			if _, err := PrepareExport(in, redact); err == nil {
				t.Fatal("split signing material accepted")
			}
		}
		plain := Tape{Script: []Step{{HTTP: &HTTP{Body: body, Headers: map[string]string{"Content-Type": "text/html"}}}}}
		if _, err := PrepareExport(plain, false); err != nil {
			t.Fatal("unsigned HTML classifier changed")
		}
	}
}

// S3: aggregate HTML screening must fail closed when its shared budget is exhausted.
func TestGD246Fix2HTMLSplitBudget(t *testing.T) {
	budget := scanBudget{remaining: 1, protectSigning: true}
	if _, err := hasHTMLScriptMarkup("<p>ab</p><p>cd</p>", "body", &budget, false); err == nil {
		t.Fatal("exhausted HTML scan budget accepted")
	}
}
