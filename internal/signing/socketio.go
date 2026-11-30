package signing

import "strings"

// SocketIOJSONPayload extracts an object or array candidate from a Socket.IO
// packet carried in an Engine.IO text message. The caller validates the JSON.
func SocketIOJSONPayload(text string) string {
	if len(text) < 3 || text[0] != '4' || text[1] < '0' || text[1] > '6' {
		return ""
	}
	kind, payload := text[1], text[2:]
	if kind == '5' || kind == '6' {
		attachments := socketIODigits(payload)
		if attachments == 0 || attachments == len(payload) || payload[attachments] != '-' {
			return ""
		}
		payload = payload[attachments+1:]
	}
	if strings.HasPrefix(payload, "/") {
		var found bool
		_, payload, found = strings.Cut(payload, ",")
		if !found {
			return ""
		}
	}
	if kind >= '2' {
		payload = payload[socketIODigits(payload):]
	}
	payload = strings.TrimLeft(payload, " \t\r\n")
	if payload != "" && (payload[0] == '{' || payload[0] == '[') {
		return payload
	}
	return ""
}

func socketIODigits(text string) int {
	i := 0
	for i < len(text) && text[i] >= '0' && text[i] <= '9' {
		i++
	}
	return i
}
