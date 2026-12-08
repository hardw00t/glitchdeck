package tape

import (
	"compress/zlib"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"mime"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/hardw00t/glitchdeck/internal/boundedinflate"
	"github.com/hardw00t/glitchdeck/internal/signing"
)

// ExportBlockedError identifies a secret without disclosing its value.
type ExportBlockedError struct {
	Kind  string
	Field string
}

func (e *ExportBlockedError) Error() string {
	return fmt.Sprintf("export blocked: secret_kind=%s field=%s", e.Kind, e.Field)
}

type scanBudget struct {
	remaining          int
	sensitive          *signing.Sensitive
	protectSigning     bool
	generatedMarkers   bool
	polling            bool
	httpBody           bool
	partialBody        bool
	multipartFormValue bool
	recordedMessage    bool
	inflater           boundedinflate.Decoder
	minDepth           int
}

func base64Byte(c byte) bool {
	return 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' ||
		c == '+' || c == '/' || c == '-' || c == '_'
}

var standardBase64 = strings.NewReplacer("-", "+", "_", "/", " ", "", "\t", "", "\r", "", "\n", "", "\f", "")

func (b *scanBudget) checkSigningBase64(s, field string, depth int) error {
	var scratch [256]byte
	buf := scratch[:]
	joinedUTF16 := false
	scanToken := func(token string, firstFoldedPart bool) error {
		folded := strings.ContainsAny(token, " \t\r\n\f")
		if len(token) < 3 && b.sensitive == nil {
			return nil
		}
		short := len(token) < 12 && b.sensitive == nil
		if strings.ContainsAny(token, "-_ \t\r\n\f") {
			if !short {
				if len(token) > b.remaining {
					return unsupportedBody(field)
				}
				b.remaining -= len(token)
			}
			token = standardBase64.Replace(token)
		}
		for offset := 0; offset < 4 && offset+2 <= len(token); offset++ {
			part := token[offset:]
			if len(part)%4 == 1 {
				part = part[:len(part)-1]
			}
			if !short {
				if len(part) > b.remaining {
					return unsupportedBody(field)
				}
				b.remaining -= len(part)
			}
			size := base64.RawStdEncoding.DecodedLen(len(part))
			if len(buf) < size {
				buf = make([]byte, size)
			}
			n, err := base64.RawStdEncoding.Decode(buf[:size], []byte(part))
			if err != nil {
				continue
			}
			decoded := string(buf[:n])
			if unsupportedBodySignature(decoded) {
				return unsupportedBody(field)
			}
			if b.sensitive != nil && b.sensitive.Matches(decoded) {
				return &ExportBlockedError{Kind: "signing_material", Field: "$"}
			}
			if (b.httpBody || b.recordedMessage) && signing.MatchesBearerHeader(decoded) {
				return &ExportBlockedError{Kind: "bearer_auth", Field: field}
			}
			for _, pattern := range signing.CredentialPatterns {
				if pattern.MatchString(decoded) {
					return &ExportBlockedError{Kind: pattern.Kind, Field: field}
				}
			}
			if short && b.httpBody && utf8.ValidString(decoded) {
				if err := checkUntypedFormCredentials(decoded, field, b, false); err != nil {
					return err
				}
			}
			if strings.HasPrefix(decoded, "\xff\xfe") || strings.HasPrefix(decoded, "\xfe\xff") {
				if offset == 0 && firstFoldedPart && joinedUTF16 {
					// This prefix was already checked as part of the complete document.
					continue
				}
				if depth >= 8 || len(decoded) > maxCassetteBody {
					return unsupportedBody(field)
				}
				class, err := classifyExportBody(decoded, "", "", "", "", field, b, false, false)
				if err != nil {
					return err
				}
				if looksLikeXML(class.text) {
					class.media = "application/xml"
				}
				previousDepth := b.minDepth
				b.minDepth = depth + 1
				_, _, err = scanClassifiedBody(class, decoded, field, false, depth+1, b)
				b.minDepth = previousDepth
				if err != nil {
					return err
				}
				if offset == 0 && folded && len(part) == len(token) {
					joinedUTF16 = true
				}
				continue
			}
			if !short {
				if depth >= 8 || len(decoded) > b.remaining {
					return unsupportedBody(field)
				}
				b.remaining -= len(decoded)
				validUTF8 := utf8.ValidString(decoded)
				if (b.httpBody || b.recordedMessage) && looksLikeXML(decoded) &&
					(!validUTF8 || !allowedXMLDeclarations(decoded, nil)) {
					return unsupportedBody(field)
				}
				if validUTF8 {
					if _, _, err := scanTextDepth(decoded, field, false, depth+1, b); err != nil {
						return err
					}
					if err := checkJSONCredentialNames(decoded, field, false, false, b); err != nil {
						return err
					}
					if b.httpBody || b.recordedMessage {
						if err := checkXMLCredentials(decoded, field, b); err != nil {
							return err
						}
					}
					if b.httpBody {
						if strings.ContainsRune(decoded, '<') {
							previousDepth := b.minDepth
							b.minDepth = depth + 1
							script, err := hasHTMLScriptMarkup(decoded, field, b, false)
							b.minDepth = previousDepth
							if script {
								return &ExportBlockedError{Kind: "unscannable_script", Field: field}
							}
							if err != nil && err != io.EOF {
								return err
							}
						}
						if err := checkUntypedFormCredentials(decoded, field, b, false); err != nil {
							return err
						}
					}
				} else if err := b.checkSigningBase64(decoded, field, depth+1); err != nil {
					return err
				}
			}
			if short {
				if offset == 0 && boundedinflate.MayBeRaw(decoded) && boundedinflate.Embedded(decoded) == "" {
					probe := *b
					compressed, err := probe.checkCompressed(decoded, field, depth+1, true)
					b.inflater = probe.inflater
					if err != nil {
						return err
					}
					if compressed {
						spent := b.remaining - probe.remaining + len(part)
						if spent > b.remaining {
							return unsupportedBody(field)
						}
						b.remaining -= spent
					}
					continue
				}
				if boundedinflate.Embedded(decoded) == "" {
					continue
				}
				if len(part) > b.remaining {
					return unsupportedBody(field)
				}
				b.remaining -= len(part)
			}
			_, err = b.checkCompressed(decoded, field, depth+1, offset == 0)
			if err != nil {
				return err
			}
		}
		return nil
	}
	for start := 0; start < len(s); {
		if !base64Byte(s[start]) {
			start++
			continue
		}
		end := start + 1
		last := end
		for ; end < len(s); end++ {
			if base64Byte(s[end]) {
				last = end + 1
			} else if !strings.ContainsRune(" \t\r\n\f", rune(s[end])) {
				break
			}
		}
		token := s[start:last]
		joinedUTF16 = false
		start = end
		if err := scanToken(token, false); err != nil {
			return err
		}
		if strings.ContainsAny(token, " \t\r\n\f") {
			first := true
			for part := range strings.FieldsSeq(token) {
				if err := scanToken(part, first); err != nil {
					return err
				}
				first = false
			}
		}
	}
	return nil
}

func (b *scanBudget) checkCompressed(data, field string, depth int, speculative bool) (bool, error) {
	return b.checkCompressedNested(data, field, depth, speculative, false)
}

func (b *scanBudget) checkCompressedNested(data, field string, depth int, speculative, allowText bool) (bool, error) {
	if unsupportedBodySignature(data) {
		return false, unsupportedBody(field)
	}
	collision := func() (bool, error) {
		if !allowText || boundedinflate.Embedded(data) != "zlib" || !utf8.ValidString(data) || depth > 8 || len(data) > b.remaining {
			return false, unsupportedBody(field)
		}
		_, _, err := scanTextCollision(data, "", "", field, false, depth, b)
		return true, err
	}
	encoding := boundedinflate.Embedded(data)
	recognized := encoding != ""
	if !recognized {
		if !speculative || !boundedinflate.MayBeRaw(data) {
			return false, nil
		}
		encoding = "deflate"
	}
	limit := min(maxCassetteBody, b.remaining)
	raw, trailing, err := b.inflater.Decode(data, encoding, limit)
	if len(raw) > limit {
		return false, unsupportedBody(field)
	}
	b.remaining -= len(raw)
	if err == nil && trailing && (recognized || len(raw) != 0 || strings.HasPrefix(data, "\x03\x00")) {
		return false, unsupportedBody(field)
	}
	if err != nil {
		if err == zlib.ErrDictionary {
			return false, unsupportedBody(field)
		}
		if len(raw) == 0 && recognized {
			return collision()
		}
		if recognized {
			return false, unsupportedBody(field)
		}
		if boundedinflate.TruncatedRaw(raw, err) {
			return false, unsupportedBody(field)
		}
		return false, nil
	}
	if !recognized && len(raw) == 0 {
		return false, nil
	}
	if depth > 8 {
		return false, unsupportedBody(field)
	}
	nested := string(raw)
	if compressed, err := b.checkCompressedNested(nested, field, depth+1, true, true); compressed || err != nil {
		return true, err
	}
	previousDepth := b.minDepth
	b.minDepth = max(b.minDepth, depth)
	_, _, err = scanExportBodyBytes(nested, "", "", "", "", field, false, depth, b)
	b.minDepth = previousDepth
	return true, err
}

// PrepareExport scans the tape without exposing secret values in errors.
func PrepareExport(t Tape, redact bool) (Tape, error) {
	return prepareExport(t, redact, scanValue)
}

func prepareExport(t Tape, redact bool, scan func(reflect.Value, string, bool, bool, *scanBudget) (reflect.Value, bool, error)) (Tape, error) {
	active, revision := t.signingSensitive.State()
	if active && t.unprotectedClippedBodies {
		return Tape{}, &ExportBlockedError{Kind: "signing_registry_changed", Field: "$"}
	}
	var sensitive *signing.Sensitive
	var match func(string) bool
	if active {
		sensitive = t.signingSensitive
		match = sensitive.Matches
	}
	remaining := 32 << 20
	if err := boundExport(reflect.ValueOf(t), &remaining, 0, match); err != nil {
		return Tape{}, err
	}
	budget := scanBudget{remaining: 64 << 20, sensitive: sensitive, protectSigning: active || t.HasSigning(), generatedMarkers: t.exportGeneratedMarkers}
	v, changed, err := scan(reflect.ValueOf(t), "$", false, t.exportGeneratedMarkers, &budget)
	redacted := err != nil && redact
	if redacted {
		v, changed, err = scanValue(reflect.ValueOf(t), "$", true, t.exportGeneratedMarkers, &budget)
	}
	if err != nil {
		return Tape{}, err
	}
	out := v.Interface().(Tape)
	if changed && len(t.Cassettes) > 0 {
		out.Cassettes = append([]Cassette(nil), out.Cassettes...)
		if err := syncRedactedCassetteRequests(t, &out); err != nil {
			return Tape{}, err
		}
	}
	if redacted {
		out.Redacted = true
		out.exportGeneratedMarkers = true
		budget.generatedMarkers = true
		if _, _, err := scanValue(reflect.ValueOf(out), "$", false, true, &budget); err != nil {
			return Tape{}, err
		}
	}
	if active {
		remaining = 32 << 20
		if err := boundExport(reflect.ValueOf(out), &remaining, 0, t.signingSensitive.Matches); err != nil {
			return Tape{}, err
		}
	}
	if _, current := t.signingSensitive.State(); current != revision {
		return Tape{}, &ExportBlockedError{Kind: "signing_registry_changed", Field: "$"}
	}
	return out, nil
}

func boundExport(v reflect.Value, remaining *int, depth int, sensitive func(string) bool) error {
	if depth > 64 {
		return unsupportedBody("$")
	}
	if !v.IsValid() {
		return nil
	}
	*remaining--
	if *remaining < 0 {
		return unsupportedBody("$")
	}
	switch v.Kind() {
	case reflect.String:
		if sensitive != nil && sensitive(v.String()) {
			return &ExportBlockedError{Kind: "signing_material", Field: "$"}
		}
		*remaining -= v.Len()
		if *remaining < 0 {
			return unsupportedBody("$")
		}
	case reflect.Interface, reflect.Pointer:
		if !v.IsNil() {
			return boundExport(v.Elem(), remaining, depth+1, sensitive)
		}
	case reflect.Struct:
		if sensitive != nil && v.Type() == reflect.TypeFor[CassetteResponse]() {
			response := v.Interface().(CassetteResponse)
			if response.BodyEncoding == "base64" {
				body, err := response.Bytes()
				if err == nil && sensitive(string(body)) {
					return &ExportBlockedError{Kind: "signing_material", Field: "$.cassettes"}
				}
			}
		}
		for i := 0; i < v.NumField(); i++ {
			if v.Type().Field(i).IsExported() {
				if err := boundExport(v.Field(i), remaining, depth+1, sensitive); err != nil {
					return err
				}
			}
		}
	case reflect.Slice, reflect.Array:
		if sensitive != nil && v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Uint8 && sensitive(string(v.Bytes())) {
			return &ExportBlockedError{Kind: "signing_material", Field: "$"}
		}
		for i := 0; i < v.Len(); i++ {
			if err := boundExport(v.Index(i), remaining, depth+1, sensitive); err != nil {
				return err
			}
		}
	case reflect.Map:
		iter := v.MapRange()
		for iter.Next() {
			if err := boundExport(iter.Key(), remaining, depth+1, sensitive); err != nil {
				return err
			}
			if err := boundExport(iter.Value(), remaining, depth+1, sensitive); err != nil {
				return err
			}
		}
	}
	return nil
}

var quotedString = regexp.MustCompile(`"(?:\\.|[^"\\])*"`)

func screenPEM(s, field string, redact bool) (string, error) {
	var clean strings.Builder
	offset := 0
	for {
		start, end := signing.PrivateKeyArmorSpan(s[offset:])
		if start < 0 {
			break
		}
		if end < 0 {
			return "", &ExportBlockedError{Kind: "private_key", Field: field}
		}
		if redact {
			clean.WriteString(s[offset : offset+start])
			clean.WriteString("REDACTED")
		}
		offset += end
	}
	if redact && offset != 0 {
		clean.WriteString(s[offset:])
		return clean.String(), nil
	}
	return s, nil
}

func scanText(s, field string, redact bool) (string, bool, error) {
	budget := scanBudget{remaining: 64 << 20}
	return scanTextDepth(s, field, redact, 0, &budget)
}

func scanTextDepth(s, field string, redact bool, depth int, budget *scanBudget) (string, bool, error) {
	if depth < budget.minDepth {
		depth = budget.minDepth
	}
	if depth > 8 {
		return "", false, &ExportBlockedError{Kind: "unsupported_encoding", Field: field}
	}
	if (budget.httpBody || budget.recordedMessage) && signing.MatchesBearerHeader(s) {
		return "", false, &ExportBlockedError{Kind: "bearer_auth", Field: field}
	}
	if budget.recordedMessage && strings.ContainsAny(s, "&%") {
		view := s
		for n := 0; ; n++ {
			if n >= 8 || len(view) > budget.remaining/2 {
				return "", false, unsupportedBody(field)
			}
			budget.remaining -= 2 * len(view)
			next := decodeSSEPercent(html.UnescapeString(view))
			if signing.MatchesBearerHeader(next) {
				return "", false, &ExportBlockedError{Kind: "bearer_auth", Field: field}
			}
			if next == view {
				break
			}
			view = next
		}
	}
	if budget.sensitive != nil {
		if budget.sensitive.Matches(s) {
			return "", false, &ExportBlockedError{Kind: "signing_material", Field: "$"}
		}
	}
	if err := budget.checkSigningBase64(s, field, depth); err != nil {
		return "", false, err
	}
	if depth == 0 && redact {
		if _, _, err := scanTextDepth(s, field, false, 0, budget); err == nil {
			return s, false, nil
		}
	}
	if depth == 0 && (strings.HasSuffix(field, ".url") || strings.HasSuffix(field, ".path") || strings.HasSuffix(field, ".target") || strings.HasSuffix(field, ".http_get") || strings.HasSuffix(field, ".location") || strings.HasSuffix(field, ".form")) {
		if !strings.HasSuffix(field, ".form") {
			end := strings.IndexAny(s, "?#")
			if end < 0 {
				end = len(s)
			}
			clean := signing.RedactWebhookPath(s[:end])
			if clean != s[:end] {
				if !redact {
					return "", false, &ExportBlockedError{Kind: "credential_form", Field: field}
				}
				clean, _, err := scanTextDepth(clean+s[end:], field, true, 0, budget)
				return clean, true, err
			}
		}
		prefix, query, changed := "", s, false
		if !strings.HasSuffix(field, ".form") {
			i := strings.IndexByte(s, '?')
			if i < 0 {
				return scanTextDepth(s, field+".component", redact, 1, budget)
			}
			prefix, query = s[:i+1], s[i+1:]
			clean, c, err := scanTextDepth(prefix, field+".component", redact, 1, budget)
			if err != nil {
				return "", false, err
			}
			prefix, changed = clean, c
		}
		var rebuilt strings.Builder
		offset := 0
		rebuilding := false
		componentField := field + ".form"
		for {
			part, rest, more := strings.Cut(query[offset:], "&")
			key, value, hasValue := strings.Cut(part, "=")
			cleanKey, keyChanged, err := scanTextDepth(key, componentField, redact, 1, budget)
			if err != nil {
				return "", false, err
			}
			cleanValue, valueChanged := value, false
			if hasValue {
				cleanValue, valueChanged, err = scanTextDepth(value, componentField, redact, 1, budget)
				if err != nil {
					return "", false, err
				}
				decoded, err := url.QueryUnescape(value)
				if signing.RedactWebhookPath(value) != value || err == nil && signing.RedactWebhookPath(decoded) != decoded {
					if !redact {
						return "", false, &ExportBlockedError{Kind: "credential_form", Field: field}
					}
					cleanValue, valueChanged = "REDACTED", true
				}
			}
			if rebuilding || keyChanged || valueChanged {
				size := rebuilt.Len() + len(cleanKey) + len(cleanValue)
				if !rebuilding {
					size += offset
				}
				if hasValue {
					size++
				}
				if more {
					size++
				}
				if size > 2*len(query) {
					return "", false, unsupportedBody(field)
				}
			}
			if keyChanged || valueChanged {
				if !rebuilding {
					if len(query) > budget.remaining/2 {
						return "", false, unsupportedBody(field)
					}
					budget.remaining -= 2 * len(query)
					rebuilt.Grow(2 * len(query))
					rebuilt.WriteString(query[:offset])
					rebuilding = true
				}
				rebuilt.WriteString(cleanKey)
				if hasValue {
					rebuilt.WriteByte('=')
					rebuilt.WriteString(cleanValue)
				}
				changed = true
			} else if rebuilding {
				rebuilt.WriteString(part)
			}
			offset = len(query) - len(rest)
			if !more {
				break
			}
			if rebuilding {
				rebuilt.WriteByte('&')
			}
		}
		if !changed {
			return s, false, nil
		}
		if !rebuilding {
			return prefix + query, true, nil
		}
		return prefix + rebuilt.String(), true, nil
	}
	changed := false
	var scanErr error
	if strings.Contains(s, `\`) || redact && strings.Contains(s, `"`) {
		if len(s) > budget.remaining/4 {
			return "", false, unsupportedBody(field)
		}
		budget.remaining -= 4 * len(s)
		inString, escaped, hasEscape := false, false, false
		for i := range s {
			if !inString {
				if s[i] == '"' {
					inString, hasEscape = true, false
				}
			} else if escaped {
				escaped = false
			} else if s[i] == '\\' {
				escaped, hasEscape = true, true
			} else if s[i] == '"' {
				inString = false
			}
		}
		if inString && hasEscape {
			return "", false, unsupportedBody(field)
		}
		s = quotedString.ReplaceAllStringFunc(s, func(part string) string {
			if scanErr != nil {
				return part
			}
			var value string
			if json.Unmarshal([]byte(part), &value) != nil {
				return part
			}
			if redact {
				if _, err := screenPEM(value, field, false); err != nil {
					scanErr = err
					return part
				}
			}
			if !strings.Contains(part, `\`) {
				return part
			}
			if err := checkJSONCredentialNames(value, field, redact, false, budget); err != nil {
				scanErr = err
				return part
			}
			clean, c, err := scanTextDepth(value, field, redact, depth+1, budget)
			if err != nil {
				scanErr = err
				return part
			}
			if c {
				b, _ := json.Marshal(clean)
				changed = true
				return string(b)
			}
			return part
		})
		if scanErr != nil {
			return "", false, scanErr
		}
	}
	if redact {
		clean, err := screenPEM(s, field, true)
		if err != nil {
			return "", false, err
		}
		changed = changed || clean != s
		s = clean
	}
	query := -1
	if strings.HasSuffix(field, ".url") || strings.HasSuffix(field, ".path") || strings.HasSuffix(field, ".target") || strings.HasSuffix(field, ".form") || strings.HasSuffix(field, ".location") {
		query = strings.IndexByte(s, '?')
	}
	if strings.Contains(s, "%") || (strings.Contains(s, "+") && (query >= 0 || strings.HasSuffix(field, ".form") || strings.HasSuffix(field, ".location"))) {
		if len(s) > budget.remaining/20 {
			return "", false, unsupportedBody(field)
		}
		budget.remaining -= 20 * len(s)
		var decoded strings.Builder
		var starts []int
		if redact {
			starts = make([]int, 0, len(s)+1)
		}
		for i := 0; i < len(s); {
			if redact {
				starts = append(starts, i)
			}
			if s[i] == '%' && i+2 < len(s) {
				hex := func(b byte) int {
					if b >= '0' && b <= '9' {
						return int(b - '0')
					}
					if b >= 'a' && b <= 'f' {
						return int(b-'a') + 10
					}
					if b >= 'A' && b <= 'F' {
						return int(b-'A') + 10
					}
					return -1
				}
				a, b := hex(s[i+1]), hex(s[i+2])
				if a >= 0 && b >= 0 {
					decoded.WriteByte(byte(a*16 + b))
					i += 3
					continue
				}
			}
			if s[i] == '+' && (strings.HasSuffix(field, ".form") || strings.HasSuffix(field, ".location") || query >= 0 && i > query) {
				decoded.WriteByte(' ')
			} else {
				decoded.WriteByte(s[i])
			}
			i++
		}
		if redact {
			starts = append(starts, len(s))
		}
		d := decoded.String()
		if d != s {
			_, composed, err := scanTextDepth(d, field, redact, depth+1, budget)
			if err != nil {
				return "", false, err
			}
			if composed && strings.ContainsAny(d, `\%`) {
				return "", false, unsupportedBody(field)
			}
			for _, p := range signing.CredentialPatterns {
				match := p.FindStringIndex(d)
				if match == nil {
					continue
				}
				if !redact || strings.Contains(d, `\`) {
					return "", false, &ExportBlockedError{Kind: p.Kind, Field: field}
				}
				if len(s) > budget.remaining/2 {
					return "", false, unsupportedBody(field)
				}
				budget.remaining -= 2 * len(s)
				var b strings.Builder
				b.Grow(2 * len(s))
				last, offset := 0, 0
				for match != nil {
					from, to := offset+match[0], offset+match[1]
					b.WriteString(s[last:starts[from]])
					b.WriteString("REDACTED")
					last, offset = starts[to], to
					match = p.FindStringIndex(d[offset:])
				}
				b.WriteString(s[last:])
				s = b.String()
				clean, _, err := scanTextDepth(s, field, true, depth+1, budget)
				return clean, true, err
			}
		}
	}
	for _, p := range signing.CredentialPatterns {
		if p.MatchString(s) {
			if !redact || p.Kind == "basic_auth" {
				return "", false, &ExportBlockedError{Kind: p.Kind, Field: field}
			}
			s = p.Regexp.ReplaceAllString(s, "REDACTED")
			changed = true
		}
	}
	return s, changed, nil
}

func scanBody(body string, encoded bool, encoding, contentType, transfer, field string, redact bool) (string, bool, error) {
	budget := scanBudget{remaining: 64 << 20, httpBody: true}
	return scanBodyBudget(body, encoded, encoding, contentType, transfer, field, redact, &budget)
}

func scanBodyBudget(body string, encoded bool, encoding, contentType, transfer, field string, redact bool, budget *scanBudget) (string, bool, error) {
	return scanStoredExportBody(body, encoded, encoding, contentType, transfer, field, redact, budget)
}

func scanStoredExportBody(body string, storedBase64 bool, encoding, contentType, transfer, field string, redact bool, budget *scanBudget) (string, bool, error) {
	if len(body) > budget.remaining {
		return "", false, &ExportBlockedError{Kind: "unscannable_encoding", Field: field}
	}
	budget.remaining -= len(body)
	clean, changed, err := scanExportBodyPayload(body, contentType, encoding, transfer, "", field, redact, 0, budget, storedBase64)
	if err != nil {
		return "", false, err
	}
	if changed {
		return clean, true, nil
	}
	return body, false, nil
}

func scanExportBodyBytes(body, contentType, encoding, transfer, inheritedCharset, field string, redact bool, depth int, budget *scanBudget) (string, bool, error) {
	return scanExportBodyPayload(body, contentType, encoding, transfer, inheritedCharset, field, redact, depth, budget, false)
}

func scanExportBodyPayload(body, contentType, encoding, transfer, inheritedCharset, field string, redact bool, depth int, budget *scanBudget, storedBase64 bool) (string, bool, error) {
	if depth > 8 || len(body) > maxCassetteBody {
		return "", false, &ExportBlockedError{Kind: "unscannable_encoding", Field: field}
	}
	class, err := classifyExportBody(body, contentType, encoding, transfer, inheritedCharset, field, budget, storedBase64, redact)
	if err != nil {
		return "", false, err
	}
	if class.kind != exportCompressed {
		return scanClassifiedBody(class, body, field, redact, depth, budget)
	}
	if exportCompressionMedia(class.media) != "" {
		contentType = exportDecodedMedia(class.params)
	}
	return scanCompressedExportBody(body, contentType, class.compression, inheritedCharset, field, redact, depth, budget, false)
}

func exportDecodedMedia(params map[string]string) string {
	if charset := params["charset"]; charset != "" {
		return mime.FormatMediaType("text/plain", map[string]string{"charset": charset})
	}
	return ""
}

func scanTextCollision(body, contentType, inheritedCharset, field string, redact bool, depth int, budget *scanBudget) (string, bool, error) {
	class, err := classifyExportBodyWithTextCollision(body, contentType, "", "", inheritedCharset, field, budget, false, redact, true)
	if err != nil {
		return "", false, err
	}
	previousDepth := budget.minDepth
	budget.minDepth = max(budget.minDepth, depth)
	defer func() { budget.minDepth = previousDepth }()
	return scanClassifiedBody(class, body, field, redact, depth, budget)
}

func scanCompressedExportBody(body, contentType, encoding, inheritedCharset, field string, redact bool, depth int, budget *scanBudget, speculative bool) (string, bool, error) {
	blocked := func() (string, bool, error) {
		return "", false, &ExportBlockedError{Kind: "unscannable_encoding", Field: field}
	}
	fallback := func() (string, bool, error) {
		if !speculative || boundedinflate.Embedded(body) != "zlib" || !utf8.ValidString(body) || len(body) > budget.remaining {
			return blocked()
		}
		return scanTextCollision(body, contentType, inheritedCharset, field, redact, depth, budget)
	}
	switch encoding {
	case "gzip", "x-gzip":
		encoding = "gzip"
	case "deflate":
		if boundedinflate.IsZlib(body) {
			encoding = "zlib"
		}
	default:
		return blocked()
	}
	limit := min(maxCassetteBody, budget.remaining)
	raw, trailing, err := budget.inflater.Decode(body, encoding, limit)
	if err == zlib.ErrDictionary {
		return blocked()
	}
	if len(raw) > limit {
		return blocked()
	}
	if err != nil {
		if len(raw) == 0 {
			return fallback()
		}
		return blocked()
	}
	if trailing {
		return blocked()
	}
	budget.remaining -= len(raw)
	decoded := string(raw)
	clean, changed, err := scanExportBodyBytes(decoded, contentType, "", "", inheritedCharset, field, redact, depth+1, budget)
	if err != nil {
		return "", false, err
	}
	if changed {
		return clean, true, nil
	}
	return decoded, true, nil
}
