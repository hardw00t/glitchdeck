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
	var walk func(bool) bool
	walk = func(credential bool) bool {
		value, err := d.Token()
		if err != nil {
			return true
		}
		delim, composite := value.(json.Delim)
		if credential && value != nil && !(composite && !d.More()) {
			if text, ok := value.(string); ok && (text == "" || allow != nil && allow(text)) {
				return false
			}
			return true
		}
		if !composite {
			return false
		}
		for d.More() {
			sensitive := false
			if delim == '{' {
				name, err := d.Token()
				if err != nil {
					return true
				}
				sensitive = SensitiveQueryName(name.(string))
			}
			if walk(sensitive) {
				return true
			}
		}
		_, err = d.Token()
		return err != nil
	}
	return walk(false)
}
