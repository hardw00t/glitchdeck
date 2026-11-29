package tape

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

func TestSigningExportScansDecodedEcho(t *testing.T) {
	secret := "local-key-" + strings.Repeat("g", 24)
	digest := strings.Repeat("e8", 32)
	t.Setenv("STRIPE_WEBHOOK_SECRET", secret)
	var sensitive signing.Sensitive
	h := http.Header{}
	if !(signing.Config{SecretEnv: "STRIPE_WEBHOOK_SECRET"}).Apply(h, nil, &sensitive) {
		t.Fatal("test signing key unavailable")
	}
	h.Set("Stripe-Signature", "t=1,v1="+digest)
	sensitive.ObserveHeader(h)
	for _, value := range []string{secret, digest} {
		escaped := fmt.Sprintf(`{"echo":"\u%04x%s"}`, value[0], value[1:])
		for _, step := range []Step{
			{HTTP: &HTTP{Body: escaped, Headers: map[string]string{"Content-Type": "application/json"}}},
			{WS: &WS{Path: "/ws", Messages: []string{escaped}}},
		} {
			for _, redact := range []bool{false, true} {
				doc := (Tape{Script: []Step{step}}).WithSigningProtection(&sensitive)
				out, err := PrepareExport(doc, redact)
				if err != nil {
					if strings.Contains(err.Error(), value) || strings.Contains(err.Error(), escaped) {
						t.Fatal("error disclosed signing material")
					}
					continue
				}
				if !redact || (out.Script[0].HTTP != nil && out.Script[0].HTTP.Body == escaped) || (out.Script[0].WS != nil && out.Script[0].WS.Messages[0] == escaped) {
					t.Errorf("escaped signing value was not blocked or redacted (redact=%v)", redact)
				}
			}
		}
	}
}

func TestUnsignedFaultAllowsNullParams(t *testing.T) {
	for _, rule := range []string{
		"{type: tcp-rst, params: null}",
		"{<<: {type: tcp-rst, params: {after_bytes: 1}}, params: null}",
	} {
		doc, err := Decode(strings.NewReader("version: 2\nrules: [{id: reset, fault: " + rule + "}]"))
		if err != nil || len(doc.Rules) != 1 || len(doc.Rules[0].Fault.Params) != 0 {
			t.Fatal("unsigned null params must behave like omitted params")
		}
	}
}

func TestMissingSecretDiagnosticOnlyIncludesValidatedName(t *testing.T) {
	invalid := "prefix_" + "rk_" + strings.Repeat("x", 20)
	for _, tc := range []struct {
		name     string
		wantName bool
	}{
		{"GLITCHDECK_MISSING_SIGNING_KEY", true},
		{invalid, false},
	} {
		t.Setenv(tc.name, "")
		doc := Tape{Version: 2, Target: "demo", Script: []Step{{HTTP: &HTTP{Path: "/", Signing: &signing.Config{Scheme: "stripe", SecretEnv: tc.name}}}}}
		var report RunReport
		results, err := run(context.Background(), doc, "", "", &report, false, false)
		if err != nil || len(results) != 1 || len(results[0].Failures) != 1 {
			t.Fatal("missing signing key did not produce a failure")
		}
		message := results[0].Failures[0]
		if !strings.Contains(message, signing.MissingSecret) || strings.Contains(message, tc.name) != tc.wantName {
			t.Fatal("missing signing diagnostic included an invalid name or omitted a valid name")
		}
	}
}
