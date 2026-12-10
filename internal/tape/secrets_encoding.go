package tape

import (
	"encoding/binary"
	"encoding/json"
	"encoding/xml"
	"io"
	"mime"
	"regexp"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/hardw00t/glitchdeck/internal/signing"

	"golang.org/x/net/html"
)

type utf16Order interface {
	binary.ByteOrder
	binary.AppendByteOrder
}

var xmlDeclaration = regexp.MustCompile(`(?i)^<\?xml[\t\r\n ]+[^?]*\?>`)
var xmlEncoding = regexp.MustCompile(`(?i)[\t\r\n ]encoding[\t\r\n ]*=[\t\r\n ]*(?:"([^"]*)"|'([^']*)')`)

func allowedTextEncoding(name string, order utf16Order) bool {
	name = strings.TrimSpace(name)
	if len(name) >= 2 && (name[0] == '\'' || name[0] == '"') && name[len(name)-1] == name[0] {
		name = strings.TrimSpace(name[1 : len(name)-1])
	}
	switch strings.ToLower(name) {
	case "utf-8", "utf8", "us-ascii", "ascii":
		return order == nil
	case "utf-16":
		return order != nil
	case "utf-16le":
		return order == binary.LittleEndian
	case "utf-16be":
		return order == binary.BigEndian
	}
	return false
}

func allowedXMLDeclarations(body string, order utf16Order) bool {
	body = strings.TrimLeft(strings.TrimPrefix(strings.TrimLeft(body, " \t\r\n"), "\xef\xbb\xbf"), " \t\r\n")
	if !strings.HasPrefix(body, "<?") {
		return true
	}
	match := xmlDeclaration.FindStringIndex(body)
	if match == nil {
		return true
	}
	enc := xmlEncoding.FindStringSubmatch(body[:match[1]])
	return enc == nil || allowedTextEncoding(enc[1]+enc[2], order)
}

type exportBodyKind uint8

const (
	exportCleanText exportBodyKind = iota
	exportCompressed
	exportMultipart
)

type exportBodyClass struct {
	kind        exportBodyKind
	text        string
	order       utf16Order
	media       string
	params      map[string]string
	compression string
}

func textMedia(media string) bool {
	if media == "" || strings.HasPrefix(media, "text/") || strings.HasSuffix(media, "+xml") || strings.HasSuffix(media, "+json") {
		return true
	}
	switch media {
	case "application/xml", "application/xml-dtd", "application/xml-external-parsed-entity",
		"application/json", "application/json-seq", "application/x-ndjson", "application/jsonl", "application/x-jsonlines",
		"application/x-www-form-urlencoded", "application/javascript", "application/yaml", "application/x-yaml",
		"application/sql", "application/x-sql", "application/graphql":
		return true
	}
	return false
}

func exportCompressionMedia(media string) string {
	switch media {
	case "application/gzip", "application/x-gzip":
		return "gzip"
	case "application/zlib":
		return "deflate"
	}
	return ""
}

var scriptURLWhitespace = strings.NewReplacer("\t", "", "\r", "", "\n", "")

var refreshContent = regexp.MustCompile(`(?i)^[\t\r\n\f ]*[0-9]+(?:\.[0-9]+)?[\t\r\n\f ]*(?:[;,][\t\r\n\f ]*(?:url[\t\r\n\f ]*=[\t\r\n\f ]*)?(?:"([^"]*)"|'([^']*)'|([^"']*)))?[\t\r\n\f ]*$`)

func markupURLHasCredential(value string) bool {
	// Browsers strip leading and trailing C0 controls and space before URL parsing.
	value = strings.TrimFunc(value, func(c rune) bool { return c <= ' ' })
	return signing.URLHasCredential(scriptURLWhitespace.Replace(value))
}

func unsafeHTMLURLAttribute(name, value string) bool {
	switch name {
	case "srcset", "imagesrcset":
		for rest := value; rest != ""; {
			rest = strings.TrimLeft(rest, " \t\r\n\f,")
			end := strings.IndexAny(rest, " \t\r\n\f")
			if end < 0 {
				end = len(rest)
			}
			candidate := strings.TrimRight(rest[:end], ",")
			if markupURLHasCredential(candidate) {
				return true
			}
			if len(candidate) != end {
				rest = rest[end:]
			} else if comma := strings.IndexByte(rest[end:], ','); comma >= 0 {
				rest = rest[end+comma+1:]
			} else {
				break
			}
		}
	case "ping":
		for candidate := range strings.FieldsFuncSeq(value, func(r rune) bool { return r == ' ' || r == '\t' || r == '\r' || r == '\n' || r == '\f' }) {
			if markupURLHasCredential(candidate) {
				return true
			}
		}
	case "href", "xlink:href", "src", "action", "formaction", "poster", "cite", "data":
		return markupURLHasCredential(value)
	}
	return false
}

func unsafeHTMLRefresh(value string) bool {
	match := refreshContent.FindStringSubmatch(value)
	if match == nil {
		return true
	}
	for _, destination := range match[1:] {
		if markupURLHasCredential(strings.TrimSpace(destination)) {
			return true
		}
	}
	return false
}

func unsafeScriptAttribute(name, value string) bool {
	name = strings.ToLower(name)
	if name == "srcdoc" || len(name) > 2 && strings.HasPrefix(name, "on") {
		return true
	}
	scheme, _, ok := strings.Cut(value, ":")
	if !ok {
		return false
	}
	scheme = strings.TrimLeftFunc(scheme, func(c rune) bool { return c <= ' ' })
	return strings.EqualFold(scriptURLWhitespace.Replace(scheme), "javascript")
}

func xmlMarkupMedia(media string) bool {
	switch media {
	case "application/xml", "text/xml", "application/xml-dtd", "application/xml-external-parsed-entity", "text/xml-external-parsed-entity":
		return true
	}
	return strings.HasSuffix(media, "+xml")
}

func scanXMLScriptMarkup(body string, order utf16Order) (script, complete bool) {
	d := xml.NewDecoder(strings.NewReader(strings.TrimPrefix(body, "\ufeff")))
	d.CharsetReader = func(charset string, input io.Reader) (io.Reader, error) {
		// textScanView has already decoded and checked the declared charset.
		if !allowedTextEncoding(charset, order) {
			return nil, &xml.SyntaxError{Msg: "unsupported XML charset"}
		}
		return input, nil
	}
	depth, seenRoot := 0, false
	for {
		token, err := d.Token()
		if err != nil {
			return false, err == io.EOF && seenRoot && depth == 0
		}
		switch token := token.(type) {
		case xml.StartElement:
			if depth == 0 && seenRoot || depth == 256 {
				return false, false
			}
			depth++
			seenRoot = true
			if strings.EqualFold(token.Name.Local, "script") {
				return true, true
			}
			for _, attr := range token.Attr {
				if unsafeScriptAttribute(attr.Name.Local, attr.Value) {
					return true, true
				}
			}
		case xml.EndElement:
			depth--
		case xml.CharData:
			if depth == 0 && strings.Trim(string(token), " \t\r\n") != "" {
				return false, false
			}
		}
	}
}

func hasHTMLScriptMarkup(body, field string, budget *scanBudget, redact bool) (bool, error) {
	z := html.NewTokenizer(strings.NewReader(body))
	var nesting [8]string
	foreign := nesting[:0]
	var joined, separated strings.Builder
	jsonScript := false
	textarea := false
	for {
		kind := z.Next()
		switch kind {
		case html.ErrorToken:
			if err := z.Err(); err != io.EOF {
				return false, err
			}
			for _, text := range []string{joined.String(), separated.String()} {
				if _, _, err := scanTextDepth(text, field, redact, 0, budget); err != nil {
					return false, err
				}
			}
			return false, io.EOF
		case html.TextToken:
			text := string(z.Text())
			if textarea && text != "" {
				return false, &ExportBlockedError{Kind: "credential_form", Field: field}
			}
			if jsonScript {
				if err := checkJSONCredentialNames(text, field, redact, false, budget); err != nil {
					return false, err
				}
			}
			if len(text) > (budget.remaining-1)/2 || budget.remaining < 1 {
				return false, unsupportedBody(field)
			}
			budget.remaining -= 2*len(text) + 1
			joined.WriteString(text)
			if separated.Len() != 0 {
				separated.WriteByte(' ')
			}
			separated.WriteString(text)
			if _, _, err := scanTextDepth(text, field, redact, 0, budget); err != nil {
				return false, err
			}
		case html.EndTagToken:
			tag, _ := z.TagName()
			if string(tag) == "textarea" {
				textarea = false
			}
			if string(tag) == "script" {
				jsonScript = false
			}
			if n := len(foreign); n != 0 && string(tag) == foreign[n-1] {
				foreign = foreign[:n-1]
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			tag, more := z.TagName()
			name := string(tag)
			if kind == html.StartTagToken && (name == "svg" || name == "math") {
				foreign = append(foreign, name)
			}
			// The tokenizer's raw-text inference applies to HTML, not foreign content.
			if len(foreign) != 0 {
				z.NextIsNotRawText()
			}
			if budget.protectSigning && name[strings.LastIndexByte(name, ':')+1:] == "script" {
				return true, nil
			}
			var raw string
			if redact && more {
				raw = string(z.Raw())
			}
			index := 0
			input := budget.httpBody && (name == "input" || name == "textarea")
			var inputName, equiv, content string
			var hasName, hasValue, hasType, nonemptyValue, password, scriptType, hasEquiv, hasContent bool
			for more {
				var attr, value []byte
				attr, value, more = z.TagAttr()
				attrName := string(attr)
				if input {
					switch attrName {
					case "name":
						if !hasName {
							inputName, hasName = string(value), true
						}
					case "value":
						if !hasValue {
							hasValue, nonemptyValue = true, len(value) != 0
						}
					case "type":
						if !hasType {
							hasType = true
							password = strings.EqualFold(strings.TrimSpace(string(value)), "password")
						}
					}
				}
				if budget.httpBody && name == "meta" {
					if attrName == "http-equiv" && !hasEquiv {
						equiv, hasEquiv = string(value), true
					} else if attrName == "content" && !hasContent {
						content, hasContent = string(value), true
					}
				}
				if name == "script" && attrName == "type" && !scriptType {
					scriptType = true
					media, _, err := mime.ParseMediaType(string(value))
					jsonScript = err == nil && (media == "application/json" || strings.HasSuffix(media, "+json"))
				}
				if budget.httpBody && unsafeHTMLURLAttribute(attrName, string(value)) {
					return false, &ExportBlockedError{Kind: "credential_form", Field: field}
				}
				if budget.protectSigning && unsafeScriptAttribute(attrName[strings.LastIndexByte(attrName, ':')+1:], string(value)) {
					return true, nil
				}
				position := index
				index++
				decode := func(input string) (string, error) {
					tokenizer := html.NewTokenizer(strings.NewReader(input))
					tokenizer.Next()
					_, hasAttr := tokenizer.TagName()
					for i := 0; hasAttr; i++ {
						_, v, next := tokenizer.TagAttr()
						hasAttr = next
						if i == position {
							return string(v), nil
						}
					}
					return "", io.ErrUnexpectedEOF
				}
				if err := checkDerived(raw, string(value), field, redact, budget, decode); err != nil {
					return false, err
				}
			}
			if input && name == "textarea" && signing.SensitiveQueryName(inputName) && (kind == html.StartTagToken || len(foreign) == 0) {
				textarea = true
			}
			if budget.httpBody && name == "meta" && strings.EqualFold(strings.TrimSpace(equiv), "refresh") && unsafeHTMLRefresh(content) {
				return false, &ExportBlockedError{Kind: "credential_form", Field: field}
			}
			if name == "input" && nonemptyValue && (password || signing.SensitiveQueryName(inputName)) {
				return false, &ExportBlockedError{Kind: "credential_form", Field: field}
			}
		}
	}
}

func unsupportedBodySignature(body string) bool {
	return strings.HasPrefix(body, "BZh") ||
		strings.HasPrefix(body, "\xfd7zXZ\x00") || strings.HasPrefix(body, "\x28\xb5\x2f\xfd") ||
		strings.HasPrefix(body, "7z\xbc\xaf\x27\x1c") || strings.HasPrefix(body, "\x1f\x9d") ||
		strings.HasPrefix(body, "\x04\x22\x4d\x18") || strings.HasPrefix(body, "Rar!\x1a\x07") ||
		strings.HasPrefix(body, "PK\x03\x04") || strings.HasPrefix(body, "PK\x05\x06") ||
		strings.HasPrefix(body, "%PDF-") || strings.HasPrefix(body, "GIF87a") || strings.HasPrefix(body, "GIF89a") ||
		len(body) >= 12 && (body[4:8] == "ftyp" || body[:4] == "RIFF" && (body[8:12] == "WEBP" || body[8:12] == "WAVE")) ||
		strings.HasPrefix(body, "wOFF") || strings.HasPrefix(body, "wOF2") || strings.HasPrefix(body, "OTTO") ||
		strings.HasPrefix(body, "OggS") || len(body) >= 10 && strings.HasPrefix(body, "ID3") ||
		len(body) >= 262 && body[257:262] == "ustar"
}

var htmlContentCharset = regexp.MustCompile(`(?i:charset)[\t\r\n\f ]*=[\t\r\n\f ]*(?:"([^"]*)"|'([^']*)'|([^"' \t\r\n\f;]+))`)

func htmlDeclaredCharset(body string) string {
	z := html.NewTokenizer(strings.NewReader(body))
	for {
		switch z.Next() {
		case html.ErrorToken:
			return ""
		case html.StartTagToken, html.SelfClosingTagToken:
			tag, more := z.TagName()
			if string(tag) != "meta" {
				continue
			}
			var charset, content, equiv string
			var seenCharset, seenContent, seenEquiv bool
			for more {
				key, value, next := z.TagAttr()
				more = next
				switch string(key) {
				case "charset":
					if !seenCharset {
						charset, seenCharset = string(value), true
					}
				case "content":
					if !seenContent {
						content, seenContent = string(value), true
					}
				case "http-equiv":
					if !seenEquiv {
						equiv, seenEquiv = string(value), true
					}
				}
			}
			if strings.TrimSpace(charset) != "" {
				return charset
			}
			if strings.EqualFold(strings.TrimSpace(equiv), "content-type") {
				if match := htmlContentCharset.FindStringSubmatch(content); match != nil {
					for _, label := range match[1:] {
						if strings.TrimSpace(label) != "" {
							return label
						}
					}
					return "unsupported-empty-charset"
				}
			}
		}
	}
}

func classifyExportBody(body, contentType, encoding, transfer, inheritedCharset, field string, budget *scanBudget, storedBase64, redact bool) (exportBodyClass, error) {
	return classifyExportBodyWithTextCollision(body, contentType, encoding, transfer, inheritedCharset, field, budget, storedBase64, redact, false)
}

func classifyExportBodyWithTextCollision(body, contentType, encoding, transfer, inheritedCharset, field string, budget *scanBudget, storedBase64, redact, textCollision bool) (exportBodyClass, error) {
	blocked := func() (exportBodyClass, error) {
		return exportBodyClass{}, &ExportBlockedError{Kind: "unscannable_encoding", Field: field}
	}
	if storedBase64 || len(body) > maxCassetteBody {
		return blocked()
	}
	result := exportBodyClass{text: body}
	if transfer = strings.ToLower(strings.TrimSpace(transfer)); transfer != "" && transfer != "binary" && transfer != "7bit" && transfer != "8bit" {
		return blocked()
	}
	if contentType != "" {
		if len(contentType) > budget.remaining/32 {
			return blocked()
		}
		budget.remaining -= len(contentType) * 32
		var err error
		result.media, result.params, err = mime.ParseMediaType(contentType)
		if err != nil {
			return blocked()
		}
	}
	if budget.protectSigning {
		switch result.media {
		case "application/yaml", "application/x-yaml", "text/yaml", "text/x-yaml",
			"application/javascript", "application/ecmascript", "application/x-ecmascript", "application/x-javascript",
			"text/javascript", "text/ecmascript", "text/javascript1.0", "text/javascript1.1", "text/javascript1.2",
			"text/javascript1.3", "text/javascript1.4", "text/javascript1.5", "text/jscript", "text/livescript",
			"text/x-ecmascript", "text/x-javascript":
			return blocked()
		}
		if strings.HasSuffix(result.media, "+yaml") || strings.HasSuffix(result.media, "+javascript") {
			return blocked()
		}
	}
	if inheritedCharset != "" && textMedia(result.media) {
		if _, ok := result.params["charset"]; !ok {
			if result.params == nil {
				result.params = make(map[string]string, 1)
			}
			result.params["charset"] = inheritedCharset
		}
	}
	charset, charsetDeclared := result.params["charset"]
	charset = strings.ToLower(strings.TrimSpace(charset))
	if len(charset) >= 2 && (charset[0] == '\'' || charset[0] == '"') && charset[len(charset)-1] == charset[0] {
		charset = strings.TrimSpace(charset[1 : len(charset)-1])
	}
	if charsetDeclared {
		switch charset {
		case "utf-8", "utf8", "us-ascii", "ascii", "utf-16", "utf-16le", "utf-16be":
		default:
			if result.media != "text/html" {
				return blocked()
			}
		}
		result.params["charset"] = charset
	}
	encoding = strings.ToLower(strings.TrimSpace(encoding))
	switch encoding {
	case "", "identity":
		encoding = ""
	case "gzip", "x-gzip":
		encoding = "gzip"
	case "deflate":
	default:
		return blocked()
	}
	declaredJSON := (result.media == "application/json" || strings.HasSuffix(result.media, "+json")) && json.Valid([]byte(body))
	if encoding == "" {
		encoding = exportCompressionMedia(result.media)
	}
	if encoding == "" {
		switch {
		case !declaredJSON && strings.HasPrefix(body, "\x1f\x8b"):
			encoding = "gzip"
		case !textCollision && !declaredJSON && len(body) >= 8 && body[0]&15 == 8 && body[0]>>4 <= 7 && (int(body[0])*256+int(body[1]))%31 == 0:
			encoding = "deflate"
		}
	}
	if encoding != "" {
		result.kind, result.compression = exportCompressed, encoding
		return result, nil
	}
	frame := body
	compressedFrame := false
	for len(frame) >= 5 && frame[0] <= 1 {
		size := uint64(binary.BigEndian.Uint32([]byte(frame[1:5])))
		if size > uint64(len(frame)-5) {
			break
		}
		compressedFrame = compressedFrame || frame[0] == 1
		frame = frame[5+int(size):]
	}
	knownGRPC := strings.HasPrefix(result.media, "application/grpc") || strings.HasSuffix(field, ".message_b64")
	if compressedFrame || knownGRPC && len(body) >= 5 && body[0] == 1 {
		return blocked()
	}
	switch result.media {
	case "application/x-bzip2", "application/x-bzip",
		"application/x-xz", "application/zstd", "application/x-zstd", "application/x-7z-compressed",
		"application/x-tar", "application/x-rar-compressed", "application/vnd.rar",
		"application/x-compress", "application/compress", "application/x-lz4", "application/lz4":
		return blocked()
	case "application/octet-stream", "application/pdf", "application/zip":
		return blocked()
	}
	protectedSVG := budget.protectSigning && result.media == "image/svg+xml"
	if strings.HasPrefix(result.media, "image/") && !protectedSVG || strings.HasPrefix(result.media, "audio/") ||
		strings.HasPrefix(result.media, "video/") || strings.HasPrefix(result.media, "font/") {
		return blocked()
	}
	if !declaredJSON && unsupportedBodySignature(body) {
		return blocked()
	}
	if strings.HasPrefix(result.media, "multipart/") {
		if result.media == "multipart/digest" || charsetDeclared {
			return blocked()
		}
		result.kind = exportMultipart
		return result, nil
	}
	if textMedia(result.media) {
		if result.media == "text/html" || result.media == "" && htmlMarkup("", body) {
			effective := charset
			switch {
			case strings.HasPrefix(body, "\xef\xbb\xbf"):
				effective = "utf-8"
			case strings.HasPrefix(body, "\xff\xfe"):
				effective = "utf-16le"
			case strings.HasPrefix(body, "\xfe\xff"):
				effective = "utf-16be"
			case !charsetDeclared:
				if len(body) > budget.remaining {
					return blocked()
				}
				budget.remaining -= len(body)
				effective = strings.ToLower(strings.TrimSpace(htmlDeclaredCharset(body)))
				switch effective {
				case "utf-16", "utf-16le", "utf-16be", "unicode-1-1-utf-8", "unicode11utf8", "unicode20utf8", "x-unicode20utf8":
					effective = "utf-8"
				}
			}
			if effective != "" {
				if result.params == nil {
					result.params = make(map[string]string, 1)
				}
				result.params["charset"] = effective
			}
		}
		var err error
		result.text, result.order, err = textScanView(body, result.params, field, budget)
		if err != nil {
			return exportBodyClass{}, err
		}
		if err := checkStructuredTextCredentials(result.media, result.text, field, budget); err != nil {
			return exportBodyClass{}, err
		}
		if result.media == "application/json" || strings.HasSuffix(result.media, "+json") {
			if len(result.text) > budget.remaining {
				return blocked()
			}
			budget.remaining -= len(result.text)
			if !json.Valid([]byte(strings.TrimPrefix(result.text, "\ufeff"))) {
				return blocked()
			}
		}
		if htmlMarkup(result.media, result.text) {
			if len(result.text) > budget.remaining {
				return blocked()
			}
			budget.remaining -= len(result.text)
			script, err := hasHTMLScriptMarkup(result.text, field, budget, redact)
			if err != nil && err != io.EOF {
				return exportBodyClass{}, err
			}
			if script {
				return exportBodyClass{}, &ExportBlockedError{Kind: "unscannable_script", Field: field}
			}
		}
		result.kind = exportCleanText
		return result, nil
	}
	return blocked()
}

func htmlMarkup(media, text string) bool {
	return !xmlMarkupMedia(media) && (media == "text/html" || strings.HasPrefix(strings.TrimLeft(text, "\ufeff \t\r\n"), "<"))
}

func textScanView(body string, params map[string]string, field string, budget *scanBudget) (string, utf16Order, error) {
	blocked := func() (string, utf16Order, error) {
		return "", nil, &ExportBlockedError{Kind: "unscannable_encoding", Field: field}
	}
	if view := strings.TrimPrefix(body, "\xef\xbb\xbf"); len(view) >= 4 && strings.HasPrefix(view, "+/v") && strings.ContainsRune("89+/", rune(view[3])) {
		return blocked()
	}
	if strings.HasPrefix(body, "\xff\xfe\x00\x00") || strings.HasPrefix(body, "\x00\x00\xfe\xff") {
		return blocked()
	}
	var order utf16Order
	switch {
	case strings.HasPrefix(body, "\xff\xfe"):
		order = binary.LittleEndian
	case strings.HasPrefix(body, "\xfe\xff"):
		order = binary.BigEndian
	}
	charset, declared := params["charset"]
	if declared && !allowedTextEncoding(charset, order) {
		return blocked()
	}
	if order != nil {
		raw := body[2:]
		if len(raw)%2 != 0 {
			return blocked()
		}
		if len(raw) > budget.remaining/3 {
			return "", nil, unsupportedBody(field)
		}
		budget.remaining -= len(raw) * 3
		var text strings.Builder
		text.Grow(len(raw))
		for len(raw) != 0 {
			u := rune(uint16(raw[0])<<8 | uint16(raw[1]))
			if order == binary.LittleEndian {
				u = rune(uint16(raw[1])<<8 | uint16(raw[0]))
			}
			raw = raw[2:]
			if utf16.IsSurrogate(u) {
				if len(raw) < 2 {
					return blocked()
				}
				v := rune(uint16(raw[0])<<8 | uint16(raw[1]))
				if order == binary.LittleEndian {
					v = rune(uint16(raw[1])<<8 | uint16(raw[0]))
				}
				u = utf16.DecodeRune(u, v)
				if u == utf8.RuneError {
					return blocked()
				}
				raw = raw[2:]
			}
			text.WriteRune(u)
		}
		body = text.String()
	} else if strings.ContainsRune(body, 0) || !utf8.ValidString(body) {
		return blocked()
	}
	if declared && (strings.EqualFold(charset, "ascii") || strings.EqualFold(charset, "us-ascii")) {
		for _, r := range body {
			if r >= utf8.RuneSelf {
				return blocked()
			}
		}
	}
	if view := strings.TrimPrefix(body, "\xef\xbb\xbf"); len(view) >= 4 && strings.HasPrefix(view, "+/v") && strings.ContainsRune("89+/", rune(view[3])) {
		return blocked()
	}
	if strings.ContainsRune(body, 0) || !allowedXMLDeclarations(body, order) {
		return blocked()
	}
	return body, order, nil
}

func encodeUTF16Body(text string, order utf16Order, capacity int) string {
	out := order.AppendUint16(make([]byte, 0, capacity), 0xfeff)
	for _, r := range text {
		if r <= 0xffff {
			out = order.AppendUint16(out, uint16(r))
		} else {
			a, b := utf16.EncodeRune(r)
			out = order.AppendUint16(order.AppendUint16(out, uint16(a)), uint16(b))
		}
	}
	return string(out)
}
