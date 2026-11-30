package signing

import (
	"encoding/json"
	"strings"
)

// HasJSONCredential reports nonempty credential-named members in valid JSON.
// The caller must validate and bound body before calling it.
func HasJSONCredential(body string, allow func(string) bool) bool {
	d := json.NewDecoder(strings.NewReader(body))
	d.UseNumber()
	var walk func(credential, header bool) bool
	walk = func(credential, header bool) bool {
		value, err := d.Token()
		if err != nil {
			return true
		}
		delim, composite := value.(json.Delim)
		_, textValue := value.(string)
		if (credential || header && (textValue || composite)) && value != nil && !(composite && !d.More()) {
			if text, ok := value.(string); ok && (text == "" || allow != nil && allow(text)) {
				return false
			}
			return true
		}
		if !composite {
			return false
		}
		for d.More() {
			sensitive, header := false, false
			if delim == '{' {
				name, err := d.Token()
				if err != nil {
					return true
				}
				member := name.(string)
				header = SensitiveHeader(member)
				// Header-name heuristics must not hide ordinary JSON counters
				// such as max_tokens. Actual header names can still be numeric.
				sensitive = SensitiveQueryName(member) || explicitSensitiveHeader(strings.ToLower(strings.TrimSpace(member))) ||
					header && strings.ContainsRune(member, '-')
			}
			if walk(sensitive, header) {
				return true
			}
		}
		_, err = d.Token()
		return err != nil
	}
	return walk(false, false)
}
