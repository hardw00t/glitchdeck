package signing

import "testing"

func TestGD2424SwiftTempURLSigningKeyHeaders(t *testing.T) {
	for _, scope := range []string{"Account", "Container"} {
		prefix := "X-" + scope + "-Meta-Temp-URL-"
		for _, suffix := range []string{"Key", "Key-2"} {
			if name := prefix + suffix; !SensitiveHeader(name) {
				t.Errorf("%s is not classified as sensitive", name)
			}
		}
		if name := prefix + "Expires"; SensitiveHeader(name) {
			t.Errorf("non-key metadata %s classified as sensitive", name)
		}
	}
}
