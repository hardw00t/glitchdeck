package signing

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strings"
	"testing"
)

// S4: retained configuration must preserve protection through recursive decoding.
func TestRetainMatchingFromRecursiveEncoding(t *testing.T) {
	material := strings.Repeat("q", 24) + "!"
	var previous Sensitive
	previous.addSecret(material)
	encoded := strings.TrimSuffix(material, "!") + "%2521"
	quoted, _ := json.Marshal(encoded)
	for _, value := range []string{
		encoded,
		strings.ReplaceAll(string(quoted), "%", `\u0025`),
		base64.StdEncoding.EncodeToString([]byte(strings.TrimSuffix(material, "!") + "%21")),
	} {
		var retained Sensitive
		retained.RetainMatchingFrom(&previous, []string{value})
		if !retained.Matches(material) {
			t.Fatal("recursively encoded retained value lost its protection")
		}
	}
	var incomplete Sensitive
	deep := "%"
	for range 12 {
		deep = url.PathEscape(deep)
	}
	incomplete.RetainMatchingFrom(&previous, []string{deep})
	if !incomplete.Matches(material) {
		t.Fatal("incomplete scan discarded protection")
	}
	var malformed Sensitive
	malformed.RetainMatchingFrom(&previous, []string{url.PathEscape(material) + "%"})
	if !malformed.Matches(material) {
		t.Fatal("malformed escape caused protection to be discarded")
	}
}
