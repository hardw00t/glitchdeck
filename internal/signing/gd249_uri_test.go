package signing

import (
	"encoding/base64"
	"net/url"
	"strings"
	"testing"
)

func TestGD249EncodedRequestURIComponents(t *testing.T) {
	var registry Sensitive
	const secret = "fake-uri-only-credential~~?"
	registry.addSecret(secret)
	std := base64.StdEncoding.EncodeToString([]byte(secret))
	rawURL := base64.RawURLEncoding.EncodeToString([]byte(secret))
	for i, uri := range []string{
		"/next/" + rawURL + "/more",
		"/next/" + std + "/more",
		"/next?value=" + url.QueryEscape(std),
		"/next?" + rawURL + "=ordinary",
		"/next?value=" + std,
		"/next?value=%zz",
		"/next?value=" + strings.Repeat("a", 65537),
	} {
		if !registry.UnsafeRequestURI(uri) {
			t.Errorf("unsafe request URI retained in case %d", i)
		}
	}
	if registry.UnsafeRequestURI("/next?sort=asc&value=ordinary+text") {
		t.Fatal("ordinary request URI rejected")
	}
	if !new(Sensitive).UnsafeRequestURI("/next?v" + "1=%61" + strings.Repeat("a", 63)) {
		t.Fatal("encoded credential pattern was retained without an active registry")
	}
}
