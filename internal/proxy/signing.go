package proxy

import (
	"bytes"
	"encoding/json"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

func (p *Proxy) SigningSensitive() *signing.Sensitive { return &p.signingSensitive }

func (p *Proxy) safeSigningEvent(value any) any {
	sensitive := p.SigningSensitive()
	if !sensitive.Active() {
		return value
	}
	data, err := json.Marshal(value)
	if err != nil {
		return nil
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var event any
	if decoder.Decode(&event) != nil {
		return nil
	}
	var scrub func(any) any
	scrub = func(value any) any {
		switch v := value.(type) {
		case string:
			if sensitive.Matches(v) {
				return nil
			}
		case json.Number:
			if sensitive.Matches(string(v)) {
				return nil
			}
		case map[string]any:
			for key, item := range v {
				if sensitive.Matches(key) {
					delete(v, key)
				} else {
					v[key] = scrub(item)
				}
			}
		case []any:
			for i, item := range v {
				v[i] = scrub(item)
			}
		}
		return value
	}
	return scrub(event)
}
