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

func TestGD2411InspectorHeadersScreenDecodedMIMEWithoutSigning(t *testing.T) {
	secret := "gh" + "p_" + strings.Repeat("X", 36)
	encoded := "%67%68%70%5F" + strings.Repeat("%58", 36)
	for _, tc := range []struct {
		name, value string
		retained    bool
	}{
		{"Content-Type", "text/plain; note*=utf-8''" + encoded, false},
		{"Accept", "text/html, text/plain; note*0*=utf-8''%67%68; note*1*=%70%5F" + strings.Repeat("%58", 36), false},
		{"Content-Type", "text/plain; " + secret + "=value", false},
		{"Content-Type", "text/plain; note*=utf-8''%ZZ", false},
		{"Content-Type", "text/plain; note=plain; note*=utf-8''other", false},
		{"Content-Type", "text/plain; note*0*=utf-8''one; note*2*=two", false},
		{"Content-Type", "text/plain; note*=utf-8''hello%20world", true},
		{"Accept", `text/html; note="hello, world", application/json;q=0.9`, true},
		{"Content-Type", "ordinary non-mime value", true},
	} {
		for _, active := range []bool{false, true} {
			var sensitive signing.Sensitive
			headers, _ := inspectorHeaders(http.Header{tc.name: {tc.value}}, &sensitive, active)
			_, retained := headers[tc.name]
			if retained != tc.retained {
				t.Errorf("%s %q active=%t retained=%t", tc.name, tc.value, active, retained)
			}
		}
	}
	headers, _ := inspectorHeaders(http.Header{"Content-Encoding": {"gzip; ordinary"}}, nil, false)
	if headers["Content-Encoding"] != "gzip; ordinary" {
		t.Error("inactive ordinary header was withheld")
	}
}
