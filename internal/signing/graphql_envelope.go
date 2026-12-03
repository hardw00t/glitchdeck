package signing

import (
	"bytes"
	"encoding/json"
	"strings"
)

// GraphQLEnvelopeCredential screens top-level JSON request query strings.
// The budget is shared with the caller; exhaustion is treated as unsafe.
func GraphQLEnvelopeCredential(body string, budget *int) bool {
	if len(body) > *budget {
		*budget = -1
		return true
	}
	*budget -= len(body)
	dec := json.NewDecoder(strings.NewReader(body))
	start, err := dec.Token()
	if err != nil {
		return false
	}
	check := func(d *json.Decoder) bool {
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return false
			}
			if key != "query" {
				var ignored json.RawMessage
				if d.Decode(&ignored) != nil {
					return false
				}
				continue
			}
			var query string
			if d.Decode(&query) != nil {
				continue
			}
			if len(query) > *budget {
				*budget = -1
				return true
			}
			*budget -= len(query)
			if !looksLikeGraphQL(query) {
				continue
			}
			found, _ := GraphQLCredential(query, budget)
			if found || *budget < 0 {
				return true
			}
		}
		return false
	}
	if start == json.Delim('{') {
		return check(dec)
	}
	if start == json.Delim('[') {
		for dec.More() {
			var value json.RawMessage
			if dec.Decode(&value) != nil {
				return false
			}
			item := json.NewDecoder(bytes.NewReader(value))
			if token, err := item.Token(); err == nil && token == json.Delim('{') && check(item) {
				return true
			}
		}
	}
	return false
}

func looksLikeGraphQL(query string) bool {
	if !strings.Contains(query, "{") {
		return false
	}
	for {
		query = strings.TrimLeft(query, " \t\r\n,\ufeff")
		if !strings.HasPrefix(query, "#") {
			break
		}
		i := strings.IndexAny(query, "\r\n")
		if i < 0 {
			return false
		}
		query = query[i+1:]
	}
	if strings.HasPrefix(query, "{") {
		return true
	}
	for _, keyword := range []string{"query", "mutation", "subscription", "fragment"} {
		if rest, ok := strings.CutPrefix(query, keyword); ok && (rest == "" || !graphqlNameByte(rest[0]) && (rest[0] < '0' || rest[0] > '9')) {
			return true
		}
	}
	return false
}
