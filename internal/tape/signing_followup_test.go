package tape

import (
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
