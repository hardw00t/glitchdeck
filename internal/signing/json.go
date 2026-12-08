package signing

import (
	"encoding/json"
	"reflect"
	"strings"
)

// SensitiveJSONMember reports whether a member name and value denote a credential.
func SensitiveJSONMember(name string, value any) bool {
	if name == "" || !sensitiveQueryName(name, false) && !SensitiveHeader(name) {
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

const (
	jwkPrivateAny = 1 << iota
	jwkPrivateAKP
)

func jwkKeyKinds(keyType string) int {
	switch keyType {
	case "":
		return 0
	case "AKP":
		return jwkPrivateAny | jwkPrivateAKP
	default:
		return jwkPrivateAny
	}
}

func jwkPrivateKinds(name string) int {
	switch name {
	case "k", "d", "p", "q", "dp", "dq", "qi", "oth":
		return jwkPrivateAny
	case "priv":
		return jwkPrivateAKP
	default:
		return 0
	}
}

// SensitiveJWKMember reports whether a member is private for the containing object's kty.
func SensitiveJWKMember(keyType, name string) bool {
	return jwkKeyKinds(keyType)&jwkPrivateKinds(name) != 0
}

// PossiblePrivateJWKMember reports whether any JWK type treats this member as private.
func PossiblePrivateJWKMember(name string) bool {
	return jwkPrivateKinds(name) != 0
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
		var keyKinds, privateKinds int
		var sensitiveHeader, headerValue bool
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
			if member == "kty" {
				keyType, _ := child.(string)
				keyKinds |= jwkKeyKinds(keyType)
			} else {
				privateKinds |= jwkPrivateKinds(member)
			}
			if member == "name" {
				if text, ok := child.(string); ok && SensitiveHeader(text) {
					sensitiveHeader = true
				}
			} else if member == "value" {
				if text, ok := child.(string); ok && text != "" && (allow == nil || !allow(text)) {
					headerValue = true
				}
			}
			if sensitiveHeader && headerValue {
				return true
			}
			if keyKinds&privateKinds != 0 {
				return true
			}
		}
		_, err := d.Token()
		return err != nil
	}
	root, err := d.Token()
	return err != nil || walk("", root)
}
