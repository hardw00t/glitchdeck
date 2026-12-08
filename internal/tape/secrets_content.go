package tape

import (
	"encoding/json"
	"encoding/xml"
	"io"
	"mime"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/hardw00t/glitchdeck/internal/signing"

	"golang.org/x/net/html"
)

var bodyEntity = regexp.MustCompile(`&(?:amp|lt|gt|quot|apos|#[0-9]+|#[xX][0-9a-fA-F]+);`)
var xmlEntityDeclaration = regexp.MustCompile(`(?is)<!ENTITY\b|<!DOCTYPE\b(?:[^>"'\[]|"[^"]*"|'[^']*')*\[`)

const xmlNameStart = `A-Z_a-z:\x{C0}-\x{D6}\x{D8}-\x{F6}\x{F8}-\x{2FF}\x{370}-\x{37D}\x{37F}-\x{1FFF}\x{200C}-\x{200D}\x{2070}-\x{218F}\x{2C00}-\x{2FEF}\x{3001}-\x{D7FF}\x{F900}-\x{FDCF}\x{FDF0}-\x{FFFD}\x{10000}-\x{EFFFF}`
const xmlName = `[` + xmlNameStart + `][` + xmlNameStart + `0-9.\-\x{B7}\x{300}-\x{36F}\x{203F}-\x{2040}]*`

var xmlElementStart = regexp.MustCompile(`^<` + xmlName + `[\t\r\n />]`)
var xmlReference = regexp.MustCompile(`&(?:` + xmlName + `|#[0-9]+|#x[0-9a-fA-F]+);`)
var xmlDoctypeStart = regexp.MustCompile(`^<!DOCTYPE[\t\r\n ]+` + xmlName + `[\t\r\n >\[]`)
var xmlProcessingInstruction = regexp.MustCompile(`<\?` + xmlName + `(?:[\t\r\n ]|\?>)`)

func hasXMLProcessingInstruction(body string) bool {
	body = strings.TrimLeft(body, "\ufeff \t\r\n")
	if strings.HasPrefix(body, "<?xml") {
		if decl := xmlDeclaration.FindStringIndex(body); decl != nil {
			body = body[decl[1]:]
		}
	}
	return xmlProcessingInstruction.MatchString(body)
}

func looksLikeXML(body string) bool {
	for {
		body = strings.TrimLeft(body, "\ufeff \t\r\n")
		if xmlDeclaration.MatchString(body) || xmlElementStart.MatchString(body) || xmlDoctypeStart.MatchString(body) {
			return true
		}
		var end string
		switch {
		case strings.HasPrefix(body, "<!--"):
			body, end = body[4:], "-->"
		case strings.HasPrefix(body, "<?"):
			body, end = body[2:], "?>"
		default:
			return false
		}
		_, rest, ok := strings.Cut(body, end)
		if !ok {
			return false
		}
		body = rest
	}
}

func decodeBodyEntity(entity string) string {
	switch entity {
	case "&amp;":
		return "&"
	case "&lt;":
		return "<"
	case "&gt;":
		return ">"
	case "&quot;":
		return `"`
	case "&apos;":
		return "'"
	}
	digits, base := entity[2:len(entity)-1], 10
	if digits[0] == 'x' || digits[0] == 'X' {
		digits, base = digits[1:], 16
	}
	n, err := strconv.ParseUint(digits, base, 32)
	if err != nil || !(n >= 1 && n <= 0xd7ff || n >= 0xe000 && n <= 0xfffd || n >= 0x10000 && n <= 0x10ffff) {
		return entity
	}
	return string(rune(n))
}

func checkDerived(raw, decoded, field string, redact bool, budget *scanBudget, decode func(string) (string, error)) error {
	_, _, originalErr := scanTextDepth(decoded, field, false, 0, budget)
	if originalErr == nil || !redact {
		return originalErr
	}
	cleanRaw, _, err := scanTextDepth(raw, field, true, 0, budget)
	if err != nil {
		return err
	}
	cleanDecoded, _, err := scanTextDepth(decoded, field, true, 0, budget)
	if err != nil {
		return err
	}
	// Rewriting the original must remove exactly the same matches in the decoded view.
	if len(cleanRaw) > budget.remaining {
		return unsupportedBody(field)
	}
	budget.remaining -= len(cleanRaw)
	derivedClean, err := decode(cleanRaw)
	if err != nil || derivedClean != cleanDecoded {
		return originalErr
	}
	return nil
}

func scanBodyEntities(body, field string, redact bool, budget *scanBudget) error {
	if strings.Contains(body, "<!") && xmlEntityDeclaration.MatchString(body) {
		return &ExportBlockedError{Kind: "unscannable_xml_entity", Field: field}
	}
	if !strings.Contains(body, "&") {
		return nil
	}
	if len(body) > budget.remaining/2 {
		return unsupportedBody(field)
	}
	budget.remaining -= 2 * len(body)
	decode := func(s string) (string, error) {
		return bodyEntity.ReplaceAllStringFunc(s, decodeBodyEntity), nil
	}
	decoded, _ := decode(body)
	if strings.Contains(decoded, "<!") && xmlEntityDeclaration.MatchString(decoded) {
		return &ExportBlockedError{Kind: "unscannable_xml_entity", Field: field}
	}
	if decoded != body {
		return checkDerived(body, decoded, field, redact, budget, decode)
	}
	return nil
}

func decodeHeaderPairs(value string) (string, error) {
	var decoded strings.Builder
	decoded.Grow(len(value))
	inQuote, escapedQuote := false, false
	for i := 0; i < len(value); i++ {
		if value[i] == '\\' {
			i++
			if i == len(value) || value[i] < 0x20 && value[i] != '\t' || value[i] == 0x7f {
				return "", unsupportedBody("")
			}
			escapedQuote = escapedQuote || inQuote
		} else if value[i] == '"' {
			inQuote = !inQuote
			escapedQuote = false
		}
		decoded.WriteByte(value[i])
	}
	if inQuote && escapedQuote {
		return "", unsupportedBody("")
	}
	return decoded.String(), nil
}

func checkHeaderPairs(raw, decoded, field string, redact bool, budget *scanBudget) error {
	return checkDerived(raw, decoded, field, redact, budget, func(clean string) (string, error) {
		for a, b := raw, clean; ; {
			_, afterA, hasA := strings.Cut(a, `\`)
			_, afterB, hasB := strings.Cut(b, `\`)
			if !hasA && !hasB {
				break
			}
			if afterA == "" || afterB == "" || afterA[0] != afterB[0] {
				return "", unsupportedBody(field)
			}
			a, b = afterA[1:], afterB[1:]
		}
		return decodeHeaderPairs(clean)
	})
}

func unsupportedBody(field string) error {
	return &ExportBlockedError{Kind: "unsupported_encoding", Field: field}
}

func checkSSEPrivateKey(s, field string, budget *scanBudget, depth int) error {
	if depth > 8 {
		return unsupportedBody(field)
	}
	for _, pattern := range signing.CredentialPatterns {
		if pattern.Kind == "private_key" && pattern.MatchString(s) {
			return &ExportBlockedError{Kind: pattern.Kind, Field: field}
		}
	}
	if strings.Contains(s, "%") {
		if len(s) > budget.remaining/2 {
			return unsupportedBody(field)
		}
		budget.remaining -= 2 * len(s)
		decoded := decodeSSEPercent(s)
		if decoded != s {
			if err := checkSSEPrivateKey(decoded, field, budget, depth+1); err != nil {
				return err
			}
		}
	}
	if strings.Contains(s, `\`) {
		for rest := s; rest != ""; {
			match := quotedString.FindStringIndex(rest)
			if match == nil {
				break
			}
			part := rest[match[0]:match[1]]
			rest = rest[match[1]:]
			if !strings.Contains(part, `\`) {
				continue
			}
			if len(part) > budget.remaining/2 {
				return unsupportedBody(field)
			}
			budget.remaining -= 2 * len(part)
			var decoded string
			if json.Unmarshal([]byte(part), &decoded) != nil {
				return unsupportedBody(field)
			}
			if err := checkSSEPrivateKey(decoded, field, budget, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func decodeSSEPercent(s string) string {
	if decoded, err := url.PathUnescape(s); err == nil {
		return decoded
	}
	// Decode valid escapes even when the value also contains literal percent signs.
	var decoded strings.Builder
	decoded.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if part, err := url.PathUnescape(s[i : i+3]); err == nil {
				decoded.WriteString(part)
				i += 2
				continue
			}
		}
		decoded.WriteByte(s[i])
	}
	return decoded.String()
}

func scanHeader(name, value, field string, redact bool, budget *scanBudget) (string, bool, error) {
	if budget.sensitive != nil && budget.sensitive.Matches(value) {
		return "", false, &ExportBlockedError{Kind: "signing_material", Field: "$"}
	}
	if _, _, err := scanTextDepth(name, field, false, 0, budget); err != nil {
		return "", false, err
	}
	if strings.Contains(value, "=?") {
		return "", false, unsupportedBody(field)
	}
	if strings.Contains(value, `\`) {
		if len(value) > budget.remaining/2 {
			return "", false, unsupportedBody(field)
		}
		budget.remaining -= 2 * len(value)
		decoded, err := decodeHeaderPairs(value)
		if err != nil {
			return "", false, unsupportedBody(field)
		}
		for _, suffix := range [...]string{"", ".location", ".form"} {
			if err := checkHeaderPairs(value, decoded, field+suffix, redact, budget); err != nil {
				return "", false, err
			}
		}
		for rest := value; rest != ""; {
			match := quotedString.FindStringIndex(rest)
			if match == nil {
				break
			}
			part := rest[match[0]:match[1]]
			rest = rest[match[1]:]
			if !strings.Contains(part, `\`) {
				continue
			}
			inner := part[1 : len(part)-1]
			decoded, err := decodeHeaderPairs(inner)
			if err != nil {
				return "", false, unsupportedBody(field)
			}
			if err := checkHeaderPairs(inner, decoded, field, redact, budget); err != nil {
				return "", false, err
			}
		}
	}
	for rest := value; strings.Contains(rest, ";"); {
		_, rest, _ = strings.Cut(rest, ";")
		segment, _, _ := strings.Cut(rest, ";")
		key, _, ok := strings.Cut(strings.TrimSpace(segment), "=")
		if ok && strings.Contains(key, "*") {
			return "", false, unsupportedBody(field)
		}
	}
	changed := false
	if strings.EqualFold(name, "Content-Disposition") || strings.EqualFold(name, "Content-Type") {
		if len(value) > budget.remaining/32 {
			return "", false, unsupportedBody(field)
		}
		budget.remaining -= 32 * len(value)
		media, params, err := mime.ParseMediaType(value)
		if err != nil {
			return "", false, unsupportedBody(field)
		}
		for key, param := range params {
			clean, c, err := scanTextDepth(param, field+".location", redact, 0, budget)
			if err != nil {
				return "", false, err
			}
			if c {
				params[key], changed = clean, true
			}
		}
		if changed {
			value = mime.FormatMediaType(media, params)
			if value == "" {
				return "", false, unsupportedBody(field)
			}
		}
	}
	clean, c, err := scanTextDepth(value, field, redact, 0, budget)
	if err != nil {
		return "", false, err
	}
	clean, urlChanged, err := scanTextDepth(clean, field+".location", redact, 0, budget)
	if err != nil {
		return "", false, err
	}
	clean, queryChanged, err := scanTextDepth(clean, field+".form", redact, 0, budget)
	return clean, changed || c || urlChanged || queryChanged, err
}

func scanBodyText(body, contentType, field string, redact bool) (string, bool, error) {
	return scanBody(body, false, "", contentType, "", field, redact)
}

func checkJSONCredentialNames(body, field string, redact, generatedMarker bool, budget *scanBudget) error {
	body = strings.TrimLeft(body, "\ufeff \t\r\n")
	if body == "" || body[0] != '{' && body[0] != '[' {
		return nil
	}
	if len(body) > budget.remaining/4 {
		return unsupportedBody(field)
	}
	budget.remaining -= 4 * len(body)
	if !json.Valid([]byte(body)) {
		return nil
	}
	if signing.GraphQLEnvelopeCredential(body, &budget.remaining) {
		if budget.remaining < 0 {
			return unsupportedBody(field)
		}
		return &ExportBlockedError{Kind: "credential_form", Field: field}
	}
	allow := func(text string) bool {
		if (budget.generatedMarkers || generatedMarker) && text == "REDACTED" {
			return true
		}
		if redact {
			clean, changed, err := scanTextDepth(text, field, true, 1, budget)
			return err == nil && changed && clean == "REDACTED"
		}
		return false
	}
	if signing.HasJSONCredential(body, allow) {
		return &ExportBlockedError{Kind: "credential_form", Field: field}
	}
	return nil
}

func checkPollingPackets(body, field string, budget *scanBudget) error {
	if len(body) > budget.remaining {
		return unsupportedBody(field)
	}
	budget.remaining -= len(body)
	var err error
	signing.SocketIOPollingPackets(body, func(packet string) bool {
		payload, private := signing.SocketIOJSONPayload(packet)
		if private {
			err = &ExportBlockedError{Kind: "credential_form", Field: field}
		} else if payload != "" {
			err = checkJSONCredentialNames(payload, field, false, false, budget)
		}
		return err != nil
	})
	return err
}

func checkPollingFormPackets(value, field string, budget *scanBudget) error {
	if err := checkPollingPackets(value, field, budget); err != nil {
		return err
	}
	if !strings.Contains(value, `\n`) {
		return nil
	}
	if len(value) > budget.remaining {
		return unsupportedBody(field)
	}
	budget.remaining -= len(value)
	return checkPollingPackets(signing.DecodeSocketIOPollingNewlines(value), field, budget)
}
func checkUntypedFormCredentials(body, field string, budget *scanBudget, semicolonOnly bool) error {
	if !strings.ContainsRune(body, '=') {
		return nil
	}
	if len(body) > budget.remaining {
		return unsupportedBody(field)
	}
	budget.remaining -= len(body)
	for section := range strings.SplitSeq(body, "&") {
		if semicolonOnly {
			_, section, _ = strings.Cut(section, ";")
		}
		for part := range strings.FieldsFuncSeq(section, func(r rune) bool { return r == ';' || r == '\r' || r == '\n' }) {
			key, value, ok := strings.Cut(part, "=")
			if !ok || value == "" {
				continue
			}
			key, err := url.QueryUnescape(strings.TrimSpace(key))
			if err == nil && signing.SensitiveQueryName(key) && !(budget.generatedMarkers && value == "REDACTED") {
				return &ExportBlockedError{Kind: "credential_form", Field: field}
			}
			if decoded, err := url.QueryUnescape(value); err == nil {
				if budget.httpBody && signing.FormURLHasCredential(decoded) {
					return &ExportBlockedError{Kind: "credential_form", Field: field}
				}
				if budget.httpBody && signing.MatchesBearerHeader(decoded) {
					return &ExportBlockedError{Kind: "bearer_auth", Field: field}
				}
				if err := checkJSONCredentialNames(decoded, field, false, false, budget); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func hasXHTMLInputCredential(element xml.StartElement) bool {
	if element.Name.Local != "input" || element.Name.Space != "" && element.Name.Space != "http://www.w3.org/1999/xhtml" {
		return false
	}
	var credential, nonempty bool
	for _, attr := range element.Attr {
		if attr.Name.Space != "" {
			continue
		}
		switch attr.Name.Local {
		case "name":
			credential = credential || signing.SensitiveQueryName(attr.Value)
		case "type":
			credential = credential || strings.EqualFold(strings.TrimSpace(attr.Value), "password")
		case "value":
			nonempty = nonempty || attr.Value != ""
		}
	}
	return credential && nonempty
}

const wsSecurityNamespace = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-wssecurity-secext-1.0.xsd"

func xmlCredentialElement(element xml.StartElement) bool {
	if element.Name.Local != "Password" || element.Name.Space != wsSecurityNamespace {
		return signing.SensitiveJSONMember(element.Name.Local, "")
	}
	const digestURI = "http://docs.oasis-open.org/wss/2004/01/oasis-200401-wss-username-token-profile-1.0#PasswordDigest"
	digest := false
	for _, attr := range element.Attr {
		if attr.Name.Local != "Type" || (attr.Name.Space != "" && attr.Name.Space != wsSecurityNamespace) {
			continue
		}
		value := strings.TrimSpace(attr.Value)
		if value == "PasswordText" || strings.HasSuffix(value, "#PasswordText") {
			return true
		}
		digest = digest || attr.Name.Space == "" && (value == "PasswordDigest" || value == digestURI)
	}
	return !digest
}

func scanClassifiedBody(class exportBodyClass, original, field string, redact bool, depth int, budget *scanBudget) (out string, changed bool, err error) {
	body, media := class.text, class.media
	if budget.partialBody && (partialJSONMedia(media) || media == "application/x-www-form-urlencoded") {
		return "", false, unsupportedBody(field)
	}
	if budget.partialBody && media == "" {
		// Keep existing whole-body replacement errors, but never publish the range bytes.
		defer func() {
			if err == nil {
				out, changed, err = "", false, unsupportedBody(field)
			}
		}()
	}
	if budget.polling && class.kind == exportCleanText {
		if err := checkPollingPackets(body, field, budget); err != nil {
			return "", false, err
		}
		if media != "application/x-www-form-urlencoded" && media != "application/json" &&
			!strings.HasSuffix(media, "+json") && strings.ContainsRune(body, '=') {
			if len(body) > budget.remaining {
				return "", false, unsupportedBody(field)
			}
			budget.remaining -= len(body)
			if signing.SocketIOPollingFormValues(body, func(value string) bool {
				err = checkPollingFormPackets(value, field, budget)
				return err != nil
			}) {
				if err == nil {
					err = unsupportedBody(field)
				}
				return "", false, err
			}
		}
	}
	untypedHTTP := budget.httpBody && media == ""
	if (media == "text/plain" || untypedHTTP) && signing.HasPlainFormCredential(body) ||
		budget.multipartFormValue && (media == "" || strings.HasPrefix(media, "text/")) &&
			signing.FormURLHasCredential(strings.TrimPrefix(body, "\ufeff")) {
		return "", false, &ExportBlockedError{Kind: "credential_form", Field: field}
	}
	if untypedHTTP && strings.ContainsRune(body, ';') {
		if err := checkUntypedFormCredentials(body, field, budget, true); err != nil {
			return "", false, err
		}
	}
	strictForm := media == "application/x-www-form-urlencoded"
	if strictForm || untypedHTTP && strings.ContainsRune(body, '=') {
		if strictForm && strings.ContainsRune(body, ';') {
			return "", false, unsupportedBody(field)
		}
		for rest := body; rest != ""; {
			part, next, _ := strings.Cut(rest, "&")
			key, value, hasValue := strings.Cut(part, "=")
			decodedKey, keyErr := url.QueryUnescape(key)
			if hasValue {
				decoded, err := url.QueryUnescape(value)
				if strictForm && err != nil {
					return "", false, unsupportedBody(field)
				}
				if err == nil {
					if budget.httpBody && signing.FormURLHasCredential(decoded) {
						return "", false, &ExportBlockedError{Kind: "credential_form", Field: field}
					}
					if budget.httpBody && signing.MatchesBearerHeader(decoded) {
						return "", false, &ExportBlockedError{Kind: "bearer_auth", Field: field}
					}
					if strictForm && budget.polling && keyErr == nil && decodedKey == "d" {
						if err := checkPollingFormPackets(decoded, field, budget); err != nil {
							return "", false, err
						}
					}
					if err := checkJSONCredentialNames(decoded, field, redact, false, budget); err != nil {
						return "", false, err
					}
				}
			}
			if keyErr == nil && hasValue && value != "" &&
				!(budget.generatedMarkers && value == "REDACTED") && signing.SensitiveQueryName(decodedKey) {
				if redact {
					clean, changed, err := scanTextDepth(value, field+".form", true, 1, budget)
					if err == nil && changed && clean == "REDACTED" {
						rest = next
						continue
					}
				}
				return "", false, &ExportBlockedError{Kind: "credential_form", Field: field}
			}
			rest = next
		}
	}
	xmlMedia := xmlMarkupMedia(media)
	if budget.protectSigning {
		xmlEntity := (xmlMedia || looksLikeXML(body)) &&
			(strings.Contains(body, "<![CDATA[") || strings.Contains(body, "<!--") || xmlReference.MatchString(body) || hasXMLProcessingInstruction(body))
		if xmlMedia {
			if len(body) > budget.remaining {
				return "", false, &ExportBlockedError{Kind: "unscannable_markup", Field: field}
			}
			budget.remaining -= len(body)
			script, complete := scanXMLScriptMarkup(body, class.order)
			if script {
				return "", false, &ExportBlockedError{Kind: "unscannable_script", Field: field}
			}
			// Keep the existing XML entity diagnostic, but never replace malformed XML.
			if !complete && (!xmlEntity || redact) {
				return "", false, &ExportBlockedError{Kind: "unscannable_markup", Field: field}
			}
		}
		if xmlEntity {
			return "", false, &ExportBlockedError{Kind: "unscannable_xml_entity", Field: field}
		}
		if media == "image/svg+xml" {
			return "", false, &ExportBlockedError{Kind: "unscannable_encoding", Field: field}
		}
	}
	if (class.kind == exportMultipart || media == "text/event-stream") && budget.sensitive != nil && budget.sensitive.Matches(body) {
		return "", false, &ExportBlockedError{Kind: "signing_material", Field: "$"}
	}
	if class.kind == exportMultipart {
		if err := scanExportMultipart(body, media, class.params["boundary"], field, &body, redact, depth, budget); err != nil {
			return "", false, err
		}
	}
	if class.order != nil && redact {
		defer func() {
			if changed && err == nil {
				out = encodeUTF16Body(out, class.order, len(original))
			}
		}()
	}
	xmlView := xmlMedia && media != "image/svg+xml"
	htmlView := htmlMarkup(media, body)
	if xmlView || budget.httpBody && looksLikeXML(body) {
		for _, mode := range []struct {
			separator string
			visible   bool
		}{{"", false}, {" ", false}, {"", true}, {" ", true}} {
			if mode.visible && media != "application/xhtml+xml" {
				continue
			}
			decode := func(input string) (string, error) {
				d := xml.NewDecoder(strings.NewReader(strings.TrimPrefix(input, "\ufeff")))
				d.CharsetReader = func(_ string, input io.Reader) (io.Reader, error) { return input, nil }
				var text strings.Builder
				depth, hidden := 0, 0
				var scriptText strings.Builder
				scriptDepth := 0
				textareaDepth := 0
				var password xmlCredentialText
				seenRoot := false
				for {
					token, err := d.Token()
					if err == io.EOF {
						return text.String(), nil
					}
					if err != nil {
						return "", err
					}
					switch token := token.(type) {
					case xml.StartElement:
						if (budget.httpBody || budget.recordedMessage) && !mode.visible && mode.separator == "" && hasXMLCredentialAttribute(token) {
							return "", &ExportBlockedError{Kind: "credential_form", Field: field}
						}
						if budget.httpBody && !mode.visible && mode.separator == "" && (media == "application/xhtml+xml" || token.Name.Space == "http://www.w3.org/1999/xhtml") {
							var equiv, content string
							for _, attr := range token.Attr {
								name := attr.Name.Local
								if attr.Name.Space == "http://www.w3.org/1999/xlink" {
									name = "xlink:" + name
								} else if attr.Name.Space != "" {
									continue
								}
								if unsafeHTMLURLAttribute(name, attr.Value) {
									return "", &ExportBlockedError{Kind: "credential_form", Field: field}
								}
								if name == "http-equiv" {
									equiv = attr.Value
								} else if name == "content" {
									content = attr.Value
								} else if token.Name.Local == "textarea" && name == "name" && signing.SensitiveQueryName(attr.Value) {
									textareaDepth = depth + 1
								}
							}
							if token.Name.Local == "meta" && strings.EqualFold(strings.TrimSpace(equiv), "refresh") && unsafeHTMLRefresh(content) {
								return "", &ExportBlockedError{Kind: "credential_form", Field: field}
							}
						}
						if budget.httpBody && !mode.visible && mode.separator == "" && (media == "application/xhtml+xml" || token.Name.Space == "http://www.w3.org/1999/xhtml") && token.Name.Local == "script" {
							for _, attr := range token.Attr {
								if attr.Name.Space == "" && attr.Name.Local == "type" {
									scriptMedia, _, err := mime.ParseMediaType(attr.Value)
									if err == nil && (scriptMedia == "application/json" || strings.HasSuffix(scriptMedia, "+json")) {
										scriptDepth = depth + 1
										scriptText.Reset()
									}
									break
								}
							}
						}
						if budget.httpBody && (media == "application/xhtml+xml" || token.Name.Space == "http://www.w3.org/1999/xhtml") && !mode.visible && mode.separator == "" && hasXHTMLInputCredential(token) {
							return "", &ExportBlockedError{Kind: "credential_form", Field: field}
						}
						if (budget.httpBody || budget.recordedMessage) && !mode.visible && mode.separator == "" {
							password.start(token, depth+1)
						}
						if mode.visible && depth == 0 && seenRoot {
							return "", nil
						}
						seenRoot = true
						depth++
						if mode.visible && hidden == 0 && token.Name.Space == "http://www.w3.org/1999/xhtml" {
							switch token.Name.Local {
							case "head", "script", "style", "template", "title", "noscript", "noembed", "noframes", "datalist", "iframe":
								hidden = depth
							}
							for _, attr := range token.Attr {
								if attr.Name.Space == "" && attr.Name.Local == "hidden" {
									hidden = depth
								}
							}
						}
					case xml.EndElement:
						password.end(depth)
						if textareaDepth == depth {
							textareaDepth = 0
						}
						if scriptDepth == depth {
							if err := checkJSONCredentialNames(scriptText.String(), field, redact, false, budget); err != nil {
								return "", err
							}
							scriptDepth = 0
						}
						if hidden == depth {
							hidden = 0
						}
						depth--
					case xml.CharData:
						if textareaDepth != 0 && len(token) != 0 || password.populated(token) {
							return "", &ExportBlockedError{Kind: "credential_form", Field: field}
						}
						if scriptDepth != 0 {
							scriptText.Write(token)
						}
						if mode.visible && depth == 0 && strings.Trim(string(token), " \t\r\n") != "" {
							return "", nil
						}
						if hidden == 0 {
							if text.Len() != 0 {
								text.WriteString(mode.separator)
							}
							text.Write(token)
						}
					}
				}
			}
			if len(body) > budget.remaining {
				return "", false, unsupportedBody(field)
			}
			budget.remaining -= len(body)
			view, err := decode(body)
			if err != nil {
				if _, ok := err.(*ExportBlockedError); ok {
					return "", false, err
				}
				if strings.Contains(body, "<!") && xmlEntityDeclaration.MatchString(body) {
					return "", false, &ExportBlockedError{Kind: "unscannable_xml_entity", Field: field}
				}
				// Keep HTML fragment compatibility, including unsigned XHTML-labelled
				// fragments without an XML declaration or namespace.
				if (htmlView || media == "application/xhtml+xml" && !budget.protectSigning) &&
					!strings.Contains(body, "xmlns") && !strings.Contains(body, "<?xml") {
					htmlView = true
					break
				}
				return "", false, &ExportBlockedError{Kind: "unscannable_markup", Field: field}
			}
			if !xmlView {
				break
			}
			if err := checkDerived(body, view, field, redact, budget, decode); err != nil {
				return "", false, err
			}
		}
	}
	if htmlView {
		for _, mode := range []struct {
			separator string
			visible   bool
		}{{"", false}, {" ", false}, {"", true}, {" ", true}} {
			decode := func(input string) (string, error) {
				var text strings.Builder
				if mode.visible {
					if len(input) > budget.remaining/2 {
						return "", unsupportedBody(field)
					}
					budget.remaining -= 2 * len(input)
					root, err := html.Parse(strings.NewReader(input))
					if err != nil {
						return "", err
					}
					for node := root; node != nil; {
						hidden := false
						if node.Type == html.ElementNode {
							switch node.Data {
							case "head", "script", "style", "template", "title", "noscript", "noembed", "noframes":
								hidden = true
							}
							for _, attr := range node.Attr {
								if attr.Key == "hidden" {
									hidden = true
								}
							}
						}
						if node.Type == html.TextNode {
							if text.Len() != 0 {
								text.WriteString(mode.separator)
							}
							text.WriteString(node.Data)
						}
						if !hidden && node.FirstChild != nil {
							node = node.FirstChild
							continue
						}
						for node != nil && node.NextSibling == nil {
							node = node.Parent
						}
						if node != nil {
							node = node.NextSibling
						}
					}
					return text.String(), nil
				}
				z := html.NewTokenizer(strings.NewReader(input))
				for {
					switch z.Next() {
					case html.ErrorToken:
						if z.Err() != io.EOF {
							return "", z.Err()
						}
						return text.String(), nil
					case html.TextToken:
						if text.Len() != 0 {
							text.WriteString(mode.separator)
						}
						text.Write(z.Text())
					}
				}
			}
			if len(body) > budget.remaining {
				return "", false, unsupportedBody(field)
			}
			budget.remaining -= len(body)
			view, err := decode(body)
			if err != nil {
				return "", false, unsupportedBody(field)
			}
			if err := checkDerived(body, view, field, redact, budget, decode); err != nil {
				return "", false, err
			}
		}
	}
	calendar := media == "text/calendar"
	if media == "" {
		rest := strings.TrimPrefix(body, "\ufeff")
		var first strings.Builder
		for {
			line, tail, found := strings.Cut(rest, "\n")
			line = strings.TrimSuffix(line, "\r")
			if first.Len()+len(line) > len("BEGIN:VCALENDAR") {
				break
			}
			if len(line)+1 > budget.remaining {
				return "", false, unsupportedBody(field)
			}
			budget.remaining -= len(line) + 1
			first.WriteString(line)
			if !found || len(tail) == 0 || tail[0] != ' ' && tail[0] != '\t' {
				calendar = strings.EqualFold(first.String(), "BEGIN:VCALENDAR")
				break
			}
			rest = tail[1:]
		}
	}
	if calendar && (strings.Contains(body, "\n ") || strings.Contains(body, "\n\t")) {
		if len(body) > budget.remaining {
			return "", false, unsupportedBody(field)
		}
		budget.remaining -= len(body)
		unfold := strings.NewReplacer("\r\n ", "", "\r\n\t", "", "\n ", "", "\n\t", "")
		decode := func(s string) (string, error) { return unfold.Replace(s), nil }
		view, _ := decode(body)
		if err := checkDerived(body, view, field, redact, budget, decode); err != nil {
			return "", false, err
		}
	}
	entityField := field
	if media == "application/x-www-form-urlencoded" {
		entityField += ".form"
	}
	if err := scanBodyEntities(body, entityField, redact, budget); err != nil {
		return "", false, err
	}
	if strings.ContainsRune(body, 0) {
		if len(body) > budget.remaining {
			return "", false, unsupportedBody(field)
		}
		budget.remaining -= len(body)
		stripped := strings.ReplaceAll(body, "\x00", "")
		if err := scanBodyEntities(stripped, entityField, false, budget); err != nil {
			return "", false, err
		}
		if _, _, err := scanTextDepth(stripped, field, false, 0, budget); err != nil {
			return "", false, err
		}
	}
	if media == "application/x-www-form-urlencoded" {
		field += ".form"
	}
	if media == "text/event-stream" {
		if budget.remaining < 1 || len(body) > (budget.remaining-1)/5 {
			return "", false, unsupportedBody(field)
		}
		budget.remaining -= 5*len(body) + 1
		var values strings.Builder
		values.Grow(len(body) + 1)
		var data []byte
		first := true
		for rest := body; rest != ""; {
			i := strings.IndexAny(rest, "\r\n")
			line := rest
			if i >= 0 {
				ending := rest[i]
				line, rest = rest[:i], rest[i+1:]
				if ending == '\r' && strings.HasPrefix(rest, "\n") {
					rest = rest[1:]
				}
			} else {
				rest = ""
			}
			name, value, ok := strings.Cut(line, ":")
			if budget.sensitive != nil {
				if first {
					name = strings.TrimPrefix(name, "\uFEFF")
				}
				if name == "data" {
					if data == nil {
						data = make([]byte, 0, len(body))
					}
					data = append(data, strings.TrimPrefix(value, " ")...)
					data = append(data, '\n')
				} else if name == "" && !ok && len(data) != 0 {
					if budget.sensitive.Matches(string(data)) {
						return "", false, &ExportBlockedError{Kind: "signing_material", Field: "$"}
					}
					data = data[:0]
				}
				first = false
			}
			if ok {
				values.WriteString(strings.TrimPrefix(value, " "))
			} else {
				values.WriteString(line)
			}
			values.WriteByte('\n')
		}
		if len(data) != 0 && budget.sensitive.Matches(string(data)) {
			return "", false, &ExportBlockedError{Kind: "signing_material", Field: "$"}
		}
		joined := values.String()
		for _, pattern := range signing.CredentialPatterns {
			match := pattern.FindStringIndex(joined)
			for rest := joined; match != nil; {
				if strings.Contains(rest[match[0]:match[1]], "\n") {
					return "", false, &ExportBlockedError{Kind: pattern.Kind, Field: field}
				}
				rest = rest[match[1]:]
				match = pattern.FindStringIndex(rest)
			}
		}
		var output strings.Builder
		output.Grow(2 * len(body))
		if data == nil {
			data = make([]byte, 0, len(body))
		} else {
			data = data[:0]
		}
		changed, first := false, true
		eventChanged := false
		checkEvent := func() error {
			if len(data) == 0 {
				return nil
			}
			text := string(data)
			if _, _, err := scanTextDepth(text, field, false, 0, budget); err != nil {
				return err
			}
			return checkJSONCredentialNames(text, field, false, eventChanged, budget)
		}
		for rest := body; rest != ""; {
			i := strings.IndexAny(rest, "\r\n")
			line, ending := rest, ""
			if i >= 0 {
				line, ending, rest = rest[:i], rest[i:i+1], rest[i+1:]
				if ending == "\r" && strings.HasPrefix(rest, "\n") {
					ending, rest = "\r\n", rest[1:]
				}
			} else {
				rest = ""
			}
			bom := ""
			if first && strings.HasPrefix(line, "\uFEFF") {
				bom, line = "\uFEFF", strings.TrimPrefix(line, "\uFEFF")
			}
			first = false
			if line == "" {
				if err := checkEvent(); err != nil {
					return "", false, err
				}
				data, eventChanged = data[:0], false
				output.WriteString(bom)
				output.WriteString(ending)
				continue
			}
			if err := checkSSEPrivateKey(line, field, budget, 0); err != nil {
				return "", false, err
			}
			clean, replaced, err := scanTextDepth(line, field, redact, 0, budget)
			if err != nil {
				return "", false, err
			}
			changed = changed || replaced
			name, value, _ := strings.Cut(clean, ":")
			if name == "id" || name == "event" {
				text := strings.TrimPrefix(value, " ")
				for depth := 0; ; depth++ {
					if err := checkJSONCredentialNames(text, field, false, replaced, budget); err != nil {
						return "", false, err
					}
					if !strings.Contains(text, "%") {
						break
					}
					if depth >= 8 || len(text) > budget.remaining/2 {
						return "", false, unsupportedBody(field)
					}
					budget.remaining -= 2 * len(text)
					decoded := decodeSSEPercent(text)
					if decoded == text {
						break
					}
					text = decoded
				}
			}
			output.WriteString(bom)
			output.WriteString(clean)
			output.WriteString(ending)
			if name == "data" {
				eventChanged = eventChanged || replaced
				data = append(data, strings.TrimPrefix(value, " ")...)
				data = append(data, '\n')
			}
		}
		if err := checkEvent(); err != nil {
			return "", false, err
		}
		if changed {
			return output.String(), true, nil
		}
		return body, false, nil
	}
	clean, c, err := scanTextDepth(body, field, redact, 0, budget)
	if err != nil {
		return "", false, err
	}
	if !budget.polling && (media == "text/plain" || media == "") {
		if err := checkPollingPackets(body, field, budget); err != nil {
			return "", false, err
		}
	}
	separator := ""
	switch media {
	case "application/x-ndjson", "text/x-ndjson", "application/jsonl", "application/x-jsonlines":
		separator = "\n"
	case "application/json-seq":
		separator = "\x1e"
	}
	if untypedHTTP && strings.HasPrefix(strings.TrimLeft(body, "\ufeff \t\r\n"), "\x1e") {
		separator = "\x1e"
	}
	checkRecord := func(record string) error {
		return checkJSONCredentialNames(record, field, redact && c, false, budget)
	}
	if separator == "" {
		err = checkRecord(body)
		if err == nil && (media == "text/plain" || untypedHTTP) {
			for rest := body; rest != ""; {
				end := strings.IndexAny(rest, "\r\n")
				if end < 0 {
					end = len(rest)
				}
				if end != len(body) {
					if err = checkRecord(rest[:end]); err != nil {
						break
					}
				}
				rest = rest[min(end+1, len(rest)):]
			}
		}
	} else {
		for record := range strings.SplitSeq(strings.TrimPrefix(body, "\ufeff"), separator) {
			record = strings.TrimLeft(record, " \t\r\n")
			if record != "" {
				if !json.Valid([]byte(record)) {
					return "", false, unsupportedBody(field)
				}
				// A sequence's top-level scalars need whitespace to prove they were not clipped.
				if separator == "\x1e" && !strings.ContainsRune("{[\"", rune(record[0])) &&
					!strings.ContainsRune(" \t\r\n", rune(record[len(record)-1])) {
					return "", false, unsupportedBody(field)
				}
			}
			if err = checkRecord(record); err != nil {
				break
			}
		}
	}
	if err != nil {
		return "", false, err
	}
	return clean, c || body != class.text, nil
}

func partialJSONMedia(media string) bool {
	switch media {
	case "application/json", "application/json-seq", "application/x-ndjson", "text/x-ndjson", "application/jsonl", "application/x-jsonlines":
		return true
	default:
		return strings.HasSuffix(media, "+json")
	}
}

func hasXMLCredentialAttribute(element xml.StartElement) bool {
	for _, attr := range element.Attr {
		if attr.Value != "" && attr.Name.Space != "xmlns" && signing.SensitiveJSONMember(attr.Name.Local, attr.Value) {
			return true
		}
	}
	return false
}

type xmlCredentialText int

func (p *xmlCredentialText) start(element xml.StartElement, depth int) {
	if *p == 0 && xmlCredentialElement(element) {
		*p = xmlCredentialText(depth)
	}
}

func (p *xmlCredentialText) end(depth int) {
	if *p == xmlCredentialText(depth) {
		*p = 0
	}
}

func (p xmlCredentialText) populated(text xml.CharData) bool {
	return p != 0 && len(text) != 0
}

type xmlCredentialAttributeReader struct {
	*xml.Decoder
	field string
}

func (r xmlCredentialAttributeReader) Token() (xml.Token, error) {
	token, err := r.RawToken()
	if element, ok := token.(xml.StartElement); ok && hasXMLCredentialAttribute(element) {
		return nil, &ExportBlockedError{Kind: "credential_form", Field: r.field}
	}
	return token, err
}

func checkXMLCredentials(body, field string, budget *scanBudget) error {
	if !looksLikeXML(body) {
		return nil
	}
	if len(body) > budget.remaining {
		return unsupportedBody(field)
	}
	budget.remaining -= len(body)
	d := xml.NewDecoder(strings.NewReader(strings.TrimPrefix(body, "\ufeff")))
	// Keep screening XML fragments without expanding custom entities.
	d.Strict = false
	d.CharsetReader = func(_ string, input io.Reader) (io.Reader, error) { return input, nil }
	raw := xmlCredentialAttributeReader{d, field}
	namespaceAware := budget.httpBody || budget.recordedMessage
	next := raw.Token
	if namespaceAware {
		resolved := xml.NewTokenDecoder(raw)
		resolved.Strict = false
		next = resolved.Token
	}
	var password xmlCredentialText
	depth := 0
	for {
		token, err := next()
		if err != nil {
			if blocked, ok := err.(*ExportBlockedError); ok {
				return blocked
			}
			if namespaceAware && err != io.EOF {
				// Preserve attribute screening past an unmatched end tag.
				namespaceAware = false
				next = raw.Token
				password = 0
				continue
			}
			return nil
		}
		switch token := token.(type) {
		case xml.StartElement:
			depth++
			if namespaceAware {
				password.start(token, depth)
			}
		case xml.EndElement:
			password.end(depth)
			depth--
		case xml.CharData:
			if password.populated(token) {
				return &ExportBlockedError{Kind: "credential_form", Field: field}
			}
		}
	}
}
