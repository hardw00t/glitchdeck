package proxy

import (
	"net/http"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

func TestGD2411InspectorHeadersScreenCredentialsBeforeClipping(t *testing.T) {
	secret := "gh" + "p_" + strings.Repeat("X", 36)
	for _, active := range []bool{false, true} {
		var sensitive signing.Sensitive
		if active {
			sensitive.ObserveHeader(http.Header{"Stripe-Signature": {"v" + "1=" + strings.Repeat("a", 64)}})
		}
		const media = "multipart/form-data; boundary="
		for _, padding := range []int{0, 250 - len(media), 300 - len(media)} {
			value := media + strings.Repeat("x", padding) + secret
			headers, _ := inspectorHeaders(http.Header{"Content-Type": {value}, "Content-Encoding": {"gzip"}}, &sensitive, active)
			if _, ok := headers["Content-Type"]; ok {
				t.Errorf("credential header retained (active=%t)", active)
			}
			if headers["Content-Encoding"] != "gzip" {
				t.Errorf("benign header lost (active=%t)", active)
			}
		}
		value := strings.Repeat("x", 300)
		headers, clipped := inspectorHeaders(http.Header{"Accept": {value}}, &sensitive, active)
		if headers["Accept"] != value[:256] || clipped&1 == 0 {
			t.Errorf("benign clipping changed (active=%t)", active)
		}
	}
}
