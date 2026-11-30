package signing

import (
	"net/url"
	"strings"
	"unicode/utf8"
)

// IsEngineIOPolling recognizes polling and legacy JSONP request targets.
func IsEngineIOPolling(target string) bool {
	_, query, ok := strings.Cut(target, "?")
	if !ok {
		return false
	}
	query, _, _ = strings.Cut(query, "#")
	for field := range strings.SplitSeq(query, "&") {
		name, value, _ := strings.Cut(field, "=")
		name, err := url.QueryUnescape(name)
		if err != nil || name != "transport" && name != "j" {
			continue
		}
		value, err = url.QueryUnescape(value)
		if err == nil && (name == "transport" && value == "polling" ||
			name == "j" && value != "" && socketIODigits(value) == len(value)) {
			return true
		}
	}
	return false
}

// SocketIOPollingFormValues visits decoded legacy JSONP packet data fields.
// A malformed d value returns true without invoking visit.
func SocketIOPollingFormValues(body string, visit func(string) bool) bool {
	for part := range strings.SplitSeq(body, "&") {
		name, value, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		name, err := url.QueryUnescape(name)
		if err != nil || name != "d" {
			continue
		}
		value, err = url.QueryUnescape(value)
		if err != nil || visit(value) {
			return true
		}
	}
	return false
}

var socketIOPollingNewlines = strings.NewReplacer(`\\n`, `\n`, `\n`, "\n")

// DecodeSocketIOPollingNewlines restores the legacy JSONP newline escapes.
func DecodeSocketIOPollingNewlines(value string) string {
	return socketIOPollingNewlines.Replace(value)
}

// SocketIOPollingPackets visits individual Engine.IO polling packets.
func SocketIOPollingPackets(text string, visit func(string) bool) bool {
	if digits := socketIODigits(text); digits > 0 && digits < len(text) && text[digits] == ':' &&
		socketIOLengthPackets(text, visit) {
		return true
	}
	for packet := range strings.SplitSeq(text, "\x1e") {
		if visit(packet) {
			return true
		}
	}
	return false
}

func socketIOLengthPackets(text string, visit func(string) bool) bool {
	for text != "" {
		digits := socketIODigits(text)
		if digits == 0 || digits == len(text) || text[digits] != ':' {
			return false
		}
		n := 0
		for _, c := range text[:digits] {
			if n > len(text) {
				return false
			}
			n = n*10 + int(c-'0')
		}
		rest := text[digits+1:]
		end, units := 0, 0
		for end < len(rest) && units < n {
			r, size := utf8.DecodeRuneInString(rest[end:])
			units++
			if r > 0xffff {
				units++
			}
			end += size
		}
		if units != n {
			return false
		}
		if visit(rest[:end]) {
			return true
		}
		text = rest[end:]
	}
	return false
}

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
