package signing

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strings"
	"unicode"
)

const nestedURLDepth = 3

// RedactURL removes credential parameters from a URL's path, query and fragment.
func RedactURL(raw string) string {
	return redactURL(raw, nestedURLDepth)
}

// URLHasCredential checks the URL's authority as well as its parameters.
func URLHasCredential(raw string) bool {
	return urlHasUserinfo(raw) || RedactURL(raw) != raw
}

// FormURLHasCredential screens URL references, not arbitrary form text.
func FormURLHasCredential(value string) bool {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "/") || strings.HasPrefix(value, "./") || strings.HasPrefix(value, "../") || strings.Contains(value, "://") ||
		strings.ContainsAny(value, "/%") && strings.IndexFunc(value, unicode.IsSpace) < 0 && !strings.ContainsAny(value, "\"<>\\`{}|^") {
		if redactTelegramPath(value, false) != value {
			return true
		}
	}
	if !strings.ContainsAny(value, "?#;@") {
		return false
	}
	const maxFormURL = 8 << 10
	// A Socket.IO namespace packet can look like a relative URL in a non-polling form.
	if len(value) <= maxFormURL && value[0] == '4' {
		if comma := strings.IndexByte(value, ','); comma >= 0 {
			payload, _ := SocketIOJSONPayload(value)
			if json.Valid([]byte(payload)) || comma == len(value)-1 &&
				(strings.HasPrefix(value, "40/") || strings.HasPrefix(value, "41/")) {
				return false
			}
		}
	}
	if strings.HasPrefix(value, "/") || strings.HasPrefix(value, "./") ||
		strings.HasPrefix(value, "../") || strings.Contains(value, "://") {
		return len(value) > maxFormURL || URLHasCredential(value)
	}
	if !strings.ContainsAny(value, "?#;") || strings.IndexFunc(value, unicode.IsSpace) >= 0 ||
		strings.ContainsAny(value, "\"<>\\`{}|^") {
		return false
	}
	if len(value) > maxFormURL {
		return true
	}
	u, err := url.Parse(value)
	if err != nil || u.IsAbs() {
		return false
	}
	if strings.ContainsRune(u.RawQuery, '%') {
		if _, err := url.QueryUnescape(u.RawQuery); err != nil {
			return false
		}
	}
	return RedactURL(value) != value
}

func urlHasUserinfo(raw string) bool {
	if !strings.ContainsRune(raw, '@') {
		return false
	}
	u, err := url.Parse(raw)
	return err == nil && u.User != nil
}

func redactURL(raw string, depth int) string {
	target, fragment, hasFragment := strings.Cut(raw, "#")
	clean := redactQuery(target, depth, false)
	if !hasFragment {
		return clean
	}
	cleanFragment := redactQuery(redactQueryParams(fragment, depth), depth, false)
	if clean == target && cleanFragment == fragment {
		return raw
	}
	return clean + "#" + cleanFragment
}

// RedactQuery removes credential parameters from a wire request target's path and query without normalizing it.
func RedactQuery(raw string) string {
	return redactQuery(raw, nestedURLDepth, true)
}

func redactQuery(raw string, depth int, requestTarget bool) string {
	base, query, ok := strings.Cut(raw, "?")
	path := redactTelegramPath(redactSessionPath(base), requestTarget)
	if !ok {
		return path
	}
	clean := redactQueryParams(query, depth)
	if path == base && clean == query {
		return raw
	}
	return path + "?" + clean
}

func redactSessionPath(target string) string {
	if !strings.ContainsRune(target, ';') {
		return target
	}
	path, _, _ := strings.Cut(target, "#")
	start := 0
	if slash := strings.IndexByte(path, '/'); slash > 0 && path[slash-1] == ':' && strings.HasPrefix(path[slash:], "//") {
		next := strings.IndexByte(path[slash+2:], '/')
		if next < 0 {
			return target
		}
		start = slash + 2 + next
	}
	var clean strings.Builder
	written := 0
	for start < len(path) {
		semi := strings.IndexByte(path[start:], ';')
		if semi < 0 {
			break
		}
		start += semi + 1
		end := len(path)
		if next := strings.IndexAny(path[start:], ";/"); next >= 0 {
			end = start + next
		}
		name, value, _ := strings.Cut(path[start:end], "=")
		if value != "" {
			if decoded, err := url.PathUnescape(name); err == nil && strings.EqualFold(decoded, "jsessionid") {
				clean.WriteString(path[written : end-len(value)])
				clean.WriteString("REDACTED")
				written = end
			}
		}
		start = end
	}
	if written == 0 {
		return target
	}
	clean.WriteString(target[written:])
	return clean.String()
}

var telegramBotSegment = regexp.MustCompile(`^bot[0-9]+:[A-Za-z0-9_-]+$`)
var incomingWebhookPath = regexp.MustCompile(`(?:^|/)services/T[A-Za-z0-9]+/B[A-Za-z0-9]+/[^/?#;]+`)

// RedactWebhookPath replaces a recognized incoming webhook path without screening unrelated query values.
func RedactWebhookPath(target string) string {
	if !strings.Contains(target, "services") && !strings.ContainsRune(target, '%') {
		return target
	}
	decoded, err := url.PathUnescape(target)
	if err != nil {
		return target
	}
	path := target
	prefix := ""
	rawURL, rawErr := url.Parse(target)
	u := rawURL
	if rawErr != nil || u.Host == "" {
		u, _ = url.Parse(strings.ReplaceAll(decoded, "%", "%25"))
	}
	if u != nil && u.Host != "" {
		host := strings.TrimSuffix(u.Hostname(), ".")
		if !strings.EqualFold(host, "hooks.slack.com") && !strings.EqualFold(host, "hooks.slack-gov.com") {
			return target
		}
		if rawErr == nil && rawURL.Host != "" {
			i := strings.Index(target, rawURL.EscapedPath())
			if i < 0 {
				return target
			}
			prefix, path = target[:i], target[i:]
		} else if incomingWebhookPath.MatchString(u.Path) {
			return "REDACTED"
		} else {
			return target
		}
	}
	decoded, err = url.PathUnescape(path)
	if err == nil && incomingWebhookPath.MatchString(decoded) {
		return prefix + "/REDACTED"
	}
	return target
}

func redactTelegramPath(target string, requestTarget bool) string {
	if clean := RedactWebhookPath(target); clean != target {
		return clean
	}
	if !strings.Contains(target, "bot") && !strings.ContainsRune(target, '%') {
		return target
	}
	path, _, _ := strings.Cut(target, "#")
	start := 0
	if slash := strings.IndexByte(path, '/'); slash >= 0 && strings.HasPrefix(path[slash:], "//") &&
		(!requestTarget && slash == 0 || slash > 0 && path[slash-1] == ':') {
		next := strings.IndexByte(path[slash+2:], '/')
		if next < 0 {
			return target
		}
		start = slash + 2 + next
	}
	pathStart := start
	var clean strings.Builder
	written := 0
	for start < len(path) {
		segment, _, _ := strings.Cut(path[start:], "/")
		if strings.ContainsRune(segment, '%') {
			if decoded, err := url.PathUnescape(segment); err == nil && strings.ContainsRune(decoded, '/') {
				for {
					part, rest, more := strings.Cut(decoded, "/")
					part, _, _ = strings.Cut(part, ";")
					if telegramBotSegment.MatchString(part) {
						if path[pathStart] == '/' {
							return path[:pathStart] + "/REDACTED"
						}
						return "REDACTED"
					}
					if !more {
						break
					}
					decoded = rest
				}
			}
		}
		base, _, _ := strings.Cut(segment, ";")
		if strings.HasPrefix(base, "bot") || strings.ContainsRune(base, '%') {
			if decoded, err := url.PathUnescape(base); err == nil && telegramBotSegment.MatchString(decoded) {
				clean.WriteString(path[written:start])
				clean.WriteString("botREDACTED")
				written = start + len(base)
			}
		}
		start += len(segment) + 1
	}
	if written == 0 {
		return target
	}
	clean.WriteString(target[written:])
	return clean.String()
}

func redactQueryParams(query string, depth int) string {
	var out strings.Builder
	for start := 0; start < len(query); {
		end := strings.IndexAny(query[start:], "&;")
		if end < 0 {
			end = len(query)
		} else {
			end += start
		}
		key, value, hasValue := strings.Cut(query[start:end], "=")
		decoded, _ := url.QueryUnescape(key)
		if hasValue && (SensitiveQueryName(decoded) || sensitiveNestedURL(value, depth)) {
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
		return query
	}
	out.WriteString(query)
	return out.String()
}

func sensitiveNestedURL(value string, depth int) bool {
	if redactTelegramPath(value, false) != value {
		return true
	}
	if !strings.ContainsAny(value, "?#%@") {
		return false
	}
	if len(value) > 8<<10 {
		// A possible URL that exceeds the decode budget cannot be cleared for publication.
		return true
	}
	if urlHasUserinfo(value) {
		return true
	}
	decoded, err := url.QueryUnescape(value)
	if err != nil {
		return false
	}
	parsed, err := url.Parse(decoded)
	if err != nil {
		return false
	}
	if parsed.User != nil {
		return true
	}
	if redactTelegramPath(decoded, false) != decoded {
		return true
	}
	if !strings.ContainsAny(decoded, "?#;") {
		return false
	}
	return depth == 0 || redactURL(decoded, depth-1) != decoded
}

// SensitiveQueryName reports whether a decoded query or form field name is credential-bearing.
func SensitiveQueryName(name string) bool {
	return sensitiveQueryName(name, true)
}

func sensitiveQueryName(name string, dotted bool) bool {
	sensitive := sensitiveQueryComponent
	if dotted {
		sensitive = sensitiveDottedQueryName
	}
	base, rest, bracket := strings.Cut(name, "[")
	if sensitive(base) {
		return true
	}
	for bracket {
		component, tail, closed := strings.Cut(rest, "]")
		if !closed {
			break
		}
		if sensitive(component) {
			return true
		}
		base, rest, bracket = strings.Cut(tail, "[")
		if dotted {
			if _, suffix, ok := strings.Cut(base, "."); ok && sensitive(suffix) {
				return true
			}
		}
	}
	return false
}

func sensitiveDottedQueryName(name string) bool {
	name = strings.ToLower(name)
	checkOAuth := true
	for {
		component, suffix, dotted := strings.Cut(name, ".")
		if checkOAuth {
			oauth, secret := oauthSecretQueryName(name)
			if secret {
				return true
			}
			// A later OAuth suffix cannot contain secret components absent from this one.
			checkOAuth = !oauth
		}
		if sensitiveQueryComponent(component) {
			return true
		}
		if !dotted {
			return false
		}
		name = suffix
	}
}

func sensitiveQueryComponent(name string) bool {
	name = strings.ToLower(name)
	switch name {
	case "password_hint":
		// Password hints are metadata, not credential values.
		return false
	case "api_key", "api-key", "apikey", "key", "code", "code_verifier", "device_code", "password", "auth", "token", "access_token", "accesstoken", "secret", "sig", "signature", "id_token", "refresh_token", "refreshtoken", "oauth_token", "private_token", "job_token", "client_secret", "client_assertion", "assertion", "subject_token", "actor_token", "samlart", "samlresponse", "subscription-key", "x-amz-security-token",
		"passwd", "pwd", "phpsessid", "x-plex-token", "old_password", "new_password1", "new_password2":
		return true
	}
	_, oauthSecret := oauthSecretQueryName(name)
	if strings.HasSuffix(name, "_signature") || strings.HasSuffix(name, "-signature") || oauthSecret {
		return true
	}
	for component := range strings.FieldsFuncSeq(name, func(r rune) bool { return r == '_' || r == '-' }) {
		if component == "passwd" || component == "password" {
			return true
		}
	}
	return false
}

func oauthSecretQueryName(name string) (oauth, secret bool) {
	rest, ok := strings.CutPrefix(name, "oauth")
	if !ok || rest == "" || !strings.ContainsRune("_-.", rune(rest[0])) {
		return false, false
	}
	for component := range strings.FieldsFuncSeq(rest[1:], func(r rune) bool { return strings.ContainsRune("_-.", r) }) {
		if component == "secret" {
			return true, true
		}
	}
	return true, false
}

// SensitiveEnvName reports whether an assignment name can carry credentials.
func SensitiveEnvName(name string) bool {
	if SensitiveQueryName(name) {
		return true
	}
	for i := range len(name) {
		c := name[i]
		if c != '_' && (c|0x20 < 'a' || c|0x20 > 'z') && (i == 0 || c < '0' || c > '9') {
			return false
		}
	}
	name = strings.ToLower(name)
	switch name {
	case "password_hint":
		return false
	case "sshpass", "pgpassword":
		return true
	}
	previous := ""
	for component := range strings.SplitSeq(name, "_") {
		switch component {
		case "secret", "password", "passwd", "pass", "pwd", "token":
			return true
		case "key":
			switch previous {
			case "api", "access", "private", "signing", "storage":
				return true
			}
		}
		previous = component
	}
	return false
}

// HasPlainFormCredential detects credential names and URL values in text/plain form data.
func HasPlainFormCredential(body string) bool {
	body = strings.TrimPrefix(body, "\ufeff")
	for body != "" {
		end := strings.IndexAny(body, "\r\n")
		if end < 0 {
			end = len(body)
		}
		name, value, _ := strings.Cut(body[:end], "=")
		if value != "" && (SensitiveEnvName(name) || FormURLHasCredential(value)) {
			return true
		}
		body = body[min(end+1, len(body)):]
	}
	return false
}
