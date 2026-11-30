package signing

import (
	"net/url"
	"strings"
)

// RedactQuery removes credential parameter values without normalizing the URI.
func RedactQuery(raw string) string {
	base, query, ok := strings.Cut(raw, "?")
	if !ok {
		return raw
	}
	var out strings.Builder
	for start := 0; start < len(query); {
		end := strings.IndexAny(query[start:], "&;")
		if end < 0 {
			end = len(query)
		} else {
			end += start
		}
		key, _, hasValue := strings.Cut(query[start:end], "=")
		decoded, _ := url.QueryUnescape(key)
		if hasValue && sensitiveQueryName(decoded) {
			if out.Len() == 0 {
				out.WriteString(base)
				out.WriteByte('?')
			}
			out.WriteString(query[:start])
			out.WriteString(key)
			out.WriteString("=REDACTED")
			if next := strings.IndexByte(query[end:], '&'); next >= 0 {
				end += next
			} else {
				end = len(query)
			}
			query, start = query[end:], 0
			continue
		}
		start = end + 1
	}
	if out.Len() == 0 {
		return raw
	}
	out.WriteString(query)
	return out.String()
}

func sensitiveQueryName(name string) bool {
	switch strings.ToLower(name) {
	case "api_key", "apikey", "key", "token", "access_token", "secret", "sig", "signature", "id_token", "refresh_token":
		return true
	}
	return false
}
