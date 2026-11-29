package tape

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

// Q3: HTML character references must not conceal signing material in rendered values.
func TestGD246HTMLDecodedSigningMaterial(t *testing.T) {
	secret := "local:" + strings.Repeat("Z", 24)
	t.Setenv("GD246_HTML_KEY", secret)
	var sensitive signing.Sensitive
	if !(signing.Config{SecretEnv: "GD246_HTML_KEY"}).Apply(http.Header{}, nil, &sensitive) {
		t.Fatal("test key unavailable")
	}
	encoded := "local&colon;" + secret[len("local:"):]
	for _, body := range []string{"<p>" + encoded + "</p>", "<p title='" + encoded + "'>ok</p>"} {
		in := (Tape{Script: []Step{{HTTP: &HTTP{Body: body, Headers: map[string]string{"Content-Type": "text/html"}}}}}).WithSigningProtection(&sensitive)
		for _, redact := range []bool{false, true} {
			if _, err := PrepareExport(in, redact); err == nil {
				t.Fatal("decoded signing material accepted")
			}
		}
		plain := Tape{Script: []Step{{HTTP: &HTTP{Body: body, Headers: map[string]string{"Content-Type": "text/html"}}}}}
		if _, err := PrepareExport(plain, false); err != nil {
			t.Fatal("unsigned HTML classifier changed")
		}
	}
}

// Q3: the decoded-value check must not prevent an ordinary, safe body rewrite.
func TestGD246HTMLRetainsOrdinaryRedaction(t *testing.T) {
	value := "gh" + "p_" + strings.Repeat("Q", 36)
	in := Tape{Script: []Step{{HTTP: &HTTP{
		Body:    "<p>" + value + "</p>",
		Headers: map[string]string{"Content-Type": "text/html"},
		Signing: &signing.Config{Scheme: "stripe", SecretEnv: "GD246_HTML_KEY", Mode: "preserve"},
	}}}}
	out, err := PrepareExport(in, true)
	if err != nil || out.Script[0].HTTP.Body != "<p>REDACTED</p>" {
		t.Fatal("ordinary credential could not be removed from protected HTML")
	}
}

// Q3: protected markup restrictions must not change unsigned classification.
func TestGD246HTMLClassificationBoundaries(t *testing.T) {
	for _, tc := range []struct {
		body, media        string
		protected, blocked bool
	}{
		{"<p>ok</p>", "text/html", true, false},
		{"<script>ok</script>", "text/html", true, true},
		{"<script>ok</script>", "text/html", false, false},
		{"a: b", "application/yaml", true, true},
		{"a: b", "application/yaml", false, false},
		{"<svg></svg>", "image/svg+xml", true, false},
		{"<svg></svg>", "image/svg+xml", false, true},
	} {
		budget := scanBudget{remaining: 1 << 20, protectSigning: tc.protected}
		_, err := classifyExportBody(tc.body, tc.media, "", "", "", "body", &budget, false, false)
		if (err != nil) != tc.blocked {
			t.Fatal("unexpected markup classification")
		}
	}
}

// Q7: credential-like names must never appear in missing-key diagnostics.
func TestGD246CredentialEnvironmentNames(t *testing.T) {
	for _, prefix := range []string{"npm_", "ghp_", "sk_"} {
		name := prefix + strings.Repeat("A", 36)
		config := &signing.Config{Scheme: "stripe", SecretEnv: name}
		if config.Validate("signing") == nil {
			t.Fatal("credential-like name accepted")
		}
		if strings.Contains(fmt.Sprint(missingStepSigning("step", config)), name) {
			t.Fatal("credential-like name disclosed")
		}
	}
	config := &signing.Config{Scheme: "stripe", SecretEnv: "GD246_SAFE_KEY"}
	name := "ASIA" + strings.Repeat("A", 16)
	if (signing.Config{Scheme: "stripe", SecretEnv: name}).Validate("signing") == nil {
		t.Fatal("credential-like name accepted")
	}
	if !strings.Contains(fmt.Sprint(missingStepSigning("step", config)), config.SecretEnv) {
		t.Fatal("safe environment name omitted")
	}
}

// Q8: typed YAML errors must not quote attacker-controlled keys or values.
func TestGD246TypedYAMLDiagnostics(t *testing.T) {
	secret := "sensitive" + strings.Repeat("X", 24)
	for _, input := range []string{"version: 2\n" + secret + ": true\n", "version: [" + secret + "]\n"} {
		_, err := Decode(strings.NewReader(input))
		if err == nil || strings.Contains(err.Error(), secret) || !strings.Contains(err.Error(), "schema") || !strings.Contains(err.Error(), "line") || !strings.Contains(err.Error(), "column") {
			t.Fatal("unsafe or unlocated schema diagnostic")
		}
	}
}
