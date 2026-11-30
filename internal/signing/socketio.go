package signing

import (
	"net/url"
	"strings"
)

// SocketIOJSONPayload returns an object or array candidate and whether the
// packet's namespace contains a credential query. The caller validates JSON.
func SocketIOJSONPayload(text string) (payload string, privateNamespace bool) {
	if len(text) < 3 || text[0] != '4' || text[1] < '0' || text[1] > '6' {
		return "", false
	}
	kind := text[1]
	payload = text[2:]
	if kind == '5' || kind == '6' {
		attachments := socketIODigits(payload)
		if attachments == 0 || attachments == len(payload) || payload[attachments] != '-' {
			return "", false
		}
		payload = payload[attachments+1:]
	}
	if strings.HasPrefix(payload, "/") {
		namespace, rest, found := strings.Cut(payload, ",")
		privateNamespace = socketIOPrivateNamespace(namespace)
		if !found {
			return "", privateNamespace
		}
		payload = rest
	}
	if kind >= '2' {
		payload = payload[socketIODigits(payload):]
	}
	payload = strings.TrimLeft(payload, " \t\r\n")
	if payload != "" && (payload[0] == '{' || payload[0] == '[') {
		return payload, privateNamespace
	}
	return "", privateNamespace
}

func socketIOPrivateNamespace(namespace string) bool {
	_, query, _ := strings.Cut(namespace, "?")
	for param := range strings.FieldsFuncSeq(query, func(r rune) bool { return r == '&' || r == ';' }) {
		name, value, _ := strings.Cut(param, "=")
		if value != "" {
			if decoded, err := url.QueryUnescape(name); err == nil && SensitiveQueryName(decoded) {
				return true
			}
		}
	}
	return false
}

func socketIODigits(text string) int {
	i := 0
	for i < len(text) && text[i] >= '0' && text[i] <= '9' {
		i++
	}
	return i
}
