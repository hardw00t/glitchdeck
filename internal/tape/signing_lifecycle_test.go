package tape

import (
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

func TestSigningExportFailsClosedOnRegistryRevision(t *testing.T) {
	digest := strings.Repeat("b7", 32)
	escaped := fmt.Sprintf(`{"echo":"\u%04x%s"}`, digest[0], digest[1:])
	for _, redact := range []bool{false, true} {
		var registry signing.Sensitive
		in := (Tape{Script: []Step{{WS: &WS{Path: "/ws", Messages: []string{escaped}}}}}).WithSigningProtection(&registry)
		_, err := prepareExport(in, redact, func(v reflect.Value, field string, redact, markers bool, budget *scanBudget) (reflect.Value, bool, error) {
			out, changed, err := scanValue(v, field, redact, markers, budget)
			registry.ObserveHeader(http.Header{"Stripe-Signature": {"t=1,v1=" + digest}})
			return out, changed, err
		})
		var blocked *ExportBlockedError
		if !errors.As(err, &blocked) || blocked.Kind != "signing_registry_changed" || strings.Contains(err.Error(), digest) {
			t.Errorf("registry change did not safely block export (redact=%v)", redact)
		}
	}
}
