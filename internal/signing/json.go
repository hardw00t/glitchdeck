package signing

import (
	"encoding/json"
	"reflect"
	"strings"
)

// SensitiveJSONMember reports whether a member name and value denote a credential.
func SensitiveJSONMember(name string, value any) bool {
	if name == "" || !SensitiveQueryName(name) && !SensitiveHeader(name) {
		return false
	}
	lower := strings.ToLower(strings.TrimSpace(name))
	if strings.ContainsRune(lower, '-') || explicitSensitiveHeader(lower) ||
		!strings.HasSuffix(lower, "tokens") && !strings.HasSuffix(lower, "tokencount") && !strings.HasSuffix(lower, "token_count") {
		return true
	}
	switch value.(type) {
	case json.Delim:
		return true
	case json.Number:
		return false
	}
	kind := reflect.ValueOf(value).Kind()
	return kind < reflect.Int || kind > reflect.Float64
}

// HasJSONCredential reports nonempty credential-named members and private JWKs in valid JSON.
// The caller must validate and bound body before calling it.
func HasJSONCredential(body string, allow func(string) bool) bool {
	d := json.NewDecoder(strings.NewReader(body))
	d.UseNumber()
	var walk func(name string, value any) bool
	walk = func(name string, value any) bool {
		delim, composite := value.(json.Delim)
		if SensitiveJSONMember(name, value) && value != nil && !(composite && !d.More()) {
			if text, ok := value.(string); ok && (text == "" || allow != nil && allow(text)) {
				return false
			}
			return true
		}
		if !composite {
			return false
		}
		var jwk, private bool
		for d.More() {
			member := ""
			if delim == '{' {
				name, err := d.Token()
				if err != nil {
					return true
				}
				member = name.(string)
			}
			child, err := d.Token()
			if err != nil || walk(member, child) {
				return true
			}
			switch member {
			case "kty":
				if keyType, ok := child.(string); ok && keyType != "" {
					jwk = true
				}
			case "k", "d", "p", "q", "dp", "dq", "qi", "oth":
				private = true
			}
			if jwk && private {
				return true
			}
		}
		_, err := d.Token()
		return err != nil
	}
	root, err := d.Token()
	return err != nil || walk("", root)
}
