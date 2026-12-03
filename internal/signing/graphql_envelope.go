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
		var queries []string
		var variables map[string]bool
		for d.More() {
			key, err := d.Token()
			if err != nil {
				return false
			}
			if key == "variables" {
				var raw json.RawMessage
				if d.Decode(&raw) != nil {
					return false
				}
				values := json.NewDecoder(bytes.NewReader(raw))
				if token, err := values.Token(); err == nil && token == json.Delim('{') {
					for values.More() {
						name, err := values.Token()
						if err != nil {
							break
						}
						var value json.RawMessage
						if values.Decode(&value) != nil {
							break
						}
						if string(value) != "null" {
							if variables == nil {
								variables = make(map[string]bool)
							}
							variables[name.(string)] = true
						}
					}
				}
				continue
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
			queries = append(queries, query)
		}
		for _, query := range queries {
			if len(query) > *budget {
				*budget = -1
				return true
			}
			*budget -= len(query)
			if !looksLikeGraphQL(query) {
				continue
			}
			found, complete := graphQLCredential(query, budget, variables)
			if found || !complete || *budget < 0 {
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
