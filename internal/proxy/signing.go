package proxy

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"html"
	"io"
	"mime"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/hardw00t/glitchdeck/internal/boundedinflate"
	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/signing"
)

func (p *Proxy) SigningSensitive() *signing.Sensitive { return p.signingSensitive.Load() }

// WithSigningRegistry fences replacement while publishing data screened by registry.
func (p *Proxy) WithSigningRegistry(registry *signing.Sensitive, publish func() error) (bool, error) {
	p.signingRegistryMu.RLock()
	defer p.signingRegistryMu.RUnlock()
	if p.signingSensitive.Load() != registry {
		return false, nil
	}
	return true, publish()
}

// PublicFaultState projects a response through the fault-state telemetry filter.
func (p *Proxy) PublicFaultState(state map[string]any) any {
	registry := p.SigningSensitive()
	_, revision := registry.State()
	data, err := json.Marshal(state)
	if err != nil {
		return json.RawMessage("{}")
	}
	screened := safeSigningEvent(registry, data, previewMetadataFaultState)
	if _, current := registry.State(); current != revision || p.SigningSensitive() != registry {
		return json.RawMessage("{}")
	}
	return screened
}

var errInformationalHeaders = errors.New("upstream informational headers exceed limit")

func (p *Proxy) withInformationalSigning(r *http.Request) *http.Request {
	sensitive := p.SigningSensitive()
	// An httptrace handler replaces net/http's aggregate informational header limit.
	remaining := 10 << 20
	trace := &httptrace.ClientTrace{Got1xxResponse: func(_ int, header textproto.MIMEHeader) error {
		remaining -= 32
		for name, values := range header {
			for _, value := range values {
				remaining -= len(name) + len(value) + 32
			}
		}
		if remaining < 0 {
			return errInformationalHeaders
		}
		sensitive.ObserveHeader(http.Header(header))
		if sensitive.Active() {
			p.retireUnprotectedTransports()
		}
		return nil
	}}
	return r.WithContext(httptrace.WithClientTrace(r.Context(), trace))
}

func (p *Proxy) observeResponseSigning(resp *http.Response) *signingResponseBody {
	sensitive := p.SigningSensitive()
	sensitive.ObserveHeader(resp.Header)
	if sensitive.Active() {
		p.retireUnprotectedTransports()
	}
	if resp.Body == http.NoBody {
		sensitive.ObserveHeader(resp.Trailer)
	} else if resp.StatusCode != http.StatusSwitchingProtocols &&
		(resp.ProtoMajor == 2 || resp.ContentLength < 0 || len(resp.Trailer) != 0) {
		body := &signingResponseBody{ReadCloser: resp.Body, response: resp, sensitive: sensitive, proxy: p}
		resp.Body = body
		return body
	}
	return nil
}

type signingResponseBody struct {
	io.ReadCloser
	response  *http.Response
	sensitive *signing.Sensitive
	proxy     *Proxy
	eof       bool
}

func (b *signingResponseBody) Read(dst []byte) (int, error) {
	n, err := b.ReadCloser.Read(dst)
	if err == io.EOF {
		b.eof = true
		b.sensitive.ObserveHeader(b.response.Trailer)
		if b.sensitive.Active() {
			b.proxy.retireUnprotectedTransports()
		}
	}
	return n, err
}

func (p *Proxy) signingEnabled() bool {
	return p.options.SigningEnabled || p.signingConfigured.Load()
}

func (p *Proxy) signingPreview(body string, complete bool) string {
	if !p.signingEnabled() && !p.SigningSensitive().Active() {
		return body
	}
	if !complete && p.signingEnabled() {
		return ""
	}
	if sensitive := p.SigningSensitive(); sensitive.Active() {
		if sensitive.Matches(body) {
			return ""
		}
		if strings.ContainsRune(body, '\\') {
			// Decode each token so duplicate JSON keys cannot hide an earlier value.
			decoder := json.NewDecoder(strings.NewReader(body))
			decoder.UseNumber()
			for {
				token, err := decoder.Token()
				if err != nil {
					break
				}
				if text, ok := token.(string); ok && sensitive.Matches(text) {
					return ""
				}
			}
		}
	}
	return body
}

const bodyPreviewLimit = 256

const (
	previewMetadataScannable uint32 = 1 << iota
	previewMetadataForm
	previewMetadataWS
	previewMetadataWSComplete
	previewMetadataReplayTrailersIncomplete
)

const (
	previewMetadataRequestHeaderShift        = 5
	previewMetadataResponseHeaderShift       = previewMetadataRequestHeaderShift + len(inspectorHeaderNames)
	previewMetadataProtected                 = uint32(1) << (previewMetadataResponseHeaderShift + len(inspectorHeaderNames))
	previewMetadataRequestTrailersIncomplete = previewMetadataProtected << 1
	previewMetadataSSEClipped                = previewMetadataRequestTrailersIncomplete << 1
	previewMetadataSSE                       = previewMetadataSSEClipped << 1
	previewMetadataSSEEventClipped           = previewMetadataSSE << 1
	previewMetadataSSEIDClipped              = previewMetadataSSEEventClipped << 1
	previewMetadataPlainText                 = previewMetadataSSEIDClipped << 1
	previewMetadataGRPC                      = previewMetadataPlainText << 1
	previewMetadataFaultState                = previewMetadataGRPC << 1
	previewMetadataJSON                      = previewMetadataFaultState << 1
	previewMetadataPolling                   = previewMetadataJSON << 1
)

func (p *Proxy) publishPreview(gen uint64, event map[string]any, scannable, form bool, metadata uint32) {
	if snippet, ok := event["body_snippet"].(string); ok && (!utf8.ValidString(snippet) || strings.IndexByte(snippet, 0) >= 0) {
		delete(event, "body_snippet")
	}
	if run, ok := event["run_id"].(string); ok && UnsafeFaultLabel(p.SigningSensitive(), run) {
		delete(event, "run_id")
	}
	if scannable {
		metadata |= previewMetadataScannable
	}
	if form {
		metadata |= previewMetadataForm
	}
	p.publishWithMetadata(gen, "http_req", event, metadata)
}

func previewEncodingUnambiguous(h http.Header) bool {
	if len(h.Values("Content-Encoding")) > 1 || strings.Contains(h.Get("Content-Encoding"), ",") || len(h.Values("Content-Type")) > 1 {
		return false
	}
	if values := h.Values("Content-Transfer-Encoding"); len(values) != 0 {
		if len(values) != 1 {
			return false
		}
		switch strings.ToLower(strings.TrimSpace(values[0])) {
		case "identity", "7bit", "8bit":
		default:
			return false
		}
	}
	return true
}

func scannablePreview(r *http.Request) (scannable, form, plainText bool) {
	if !previewEncodingUnambiguous(r.Header) {
		return false, false, false
	}
	encoding := strings.TrimSpace(r.Header.Get("Content-Encoding"))
	if encoding != "" && !strings.EqualFold(encoding, "identity") || unscannableEncoding(r.Header, r.TransferEncoding) {
		return false, false, false
	}
	if contentType := r.Header.Get("Content-Type"); contentType != "" {
		media, params, err := mime.ParseMediaType(contentType)
		if charset, ok := params["charset"]; ok && !strings.EqualFold(charset, "utf-8") && !strings.EqualFold(charset, "us-ascii") {
			return false, false, false
		}
		form := media == "application/x-www-form-urlencoded"
		declaredJSON := media == "application/json" || strings.HasSuffix(media, "+json")
		plainText := media == "text/plain" || !declaredJSON && strings.HasPrefix(media, "text/") &&
			strings.EqualFold(r.Method, http.MethodPost) && signing.IsEngineIOPolling(r.URL.RequestURI())
		return err == nil && (plainText || form || declaredJSON), form, plainText
	}
	return true, false, false
}

func (p *Proxy) resetSigningRegistry() {
	p.installSigningRegistry(new(signing.Sensitive))
}

func (p *Proxy) installSigningRegistry(registry *signing.Sensitive) {
	p.signingRegistryMu.Lock()
	defer p.signingRegistryMu.Unlock()
	if p.bus != nil {
		p.bus.SetEventDataFilter(func(data json.RawMessage, metadata uint32) json.RawMessage {
			return safeSigningEvent(registry, data, metadata)
		})
	}
	p.signingSensitive.Store(registry)
}

func registerSigningKeys(cfg *fault.Config, registry *signing.Sensitive) {
	for _, rule := range cfg.Rules {
		if value, ok := rule.Fault.Params["signing"]; ok && rule.Fault.Type == "dup-webhook" {
			if config, err := signing.Parse(value, "fault.params.signing"); err == nil {
				config.ObserveSecret(registry)
			}
		}
	}
}

func safeFormPreview(sensitive *signing.Sensitive, preview string) bool {
	return safeFormComponents(preview, false, sensitive.Matches, nil)
}

func safeFormComponents(preview string, changedOnly bool, unsafe func(string) bool, unsafeValue func(string, string) bool) bool {
	for field := range strings.SplitSeq(preview, "&") {
		if strings.ContainsRune(field, ';') {
			return false
		}
		name, value, _ := strings.Cut(field, "=")
		decodedName, err := url.QueryUnescape(name)
		if err != nil || value != "" && signing.SensitiveQueryName(decodedName) ||
			(!changedOnly || decodedName != name) && unsafe(decodedName) {
			return false
		}
		decodedValue, err := url.QueryUnescape(value)
		if err != nil || unsafeValue != nil && unsafeValue(decodedName, decodedValue) ||
			(!changedOnly || decodedValue != value) && unsafe(decodedValue) {
			return false
		}
	}
	return true
}

var previewBase64Run = regexp.MustCompile(`[A-Za-z0-9+/_-]+(?:[ \t\r\n\f]+[A-Za-z0-9+/_-]+)*`)
var previewBase64Alphabet = strings.NewReplacer("-", "+", "_", "/", " ", "", "\t", "", "\r", "", "\n", "", "\f", "")

func safeBodyPreview(sensitive *signing.Sensitive, preview string, form bool) bool {
	return safeMediaBodyPreview(sensitive, preview, form, false, false, false)
}

func safeMediaBodyPreview(sensitive *signing.Sensitive, preview string, form, plainText, declaredJSON, polling bool) bool {
	if len(preview) >= bodyPreviewLimit || (plainText || !form && !declaredJSON) && signing.HasPlainFormCredential(preview) {
		return false
	}
	if (polling || !form && !declaredJSON) && previewHasPollingCredential(preview) {
		return false
	}
	if !form {
		text := strings.TrimLeft(preview, "\ufeff \t\r\n")
		if declaredJSON || jsonLooking(text) {
			budget := bodyPreviewLimit * 8
			if valid := json.Valid([]byte(text)); !valid && declaredJSON || valid && (signing.HasJSONCredential(text, nil) || signing.GraphQLEnvelopeCredential(text, &budget)) {
				return false
			}
		}
		if plainText {
			for line := range strings.FieldsFuncSeq(text, func(r rune) bool { return r == '\r' || r == '\n' }) {
				line = strings.TrimLeft(line, "\ufeff \t")
				if line != "" && (line[0] == '{' || line[0] == '[') && streamHasJSONCredential(line) {
					return false
				}
			}
		}
	}
	unsafe := screenPreview(sensitive, bodyPreviewLimit, true, true, true, true)
	if form || !plainText && !declaredJSON && strings.Contains(preview, "=") {
		if !safeFormComponents(preview, true, unsafe, func(name, value string) bool {
			return signing.FormURLHasCredential(value) || streamHasJSONCredential(value) || polling && name == "d" && previewHasPollingFormCredential(value)
		}) {
			return false
		}
	} else if polling && !declaredJSON && signing.SocketIOPollingFormValues(preview, func(value string) bool {
		return unsafe(value) || previewHasPollingFormCredential(value)
	}) {
		return false
	}
	return safePreview(preview, unsafe, plainText)
}

func previewHasPollingCredential(text string) bool {
	return signing.SocketIOPollingPackets(text, func(packet string) bool {
		payload, private := signing.SocketIOJSONPayload(packet)
		return private || streamHasJSONCredential(payload)
	})
}

func previewHasPollingFormCredential(value string) bool {
	if previewHasPollingCredential(value) {
		return true
	}
	decoded := signing.DecodeSocketIOPollingNewlines(value)
	return decoded != value && previewHasPollingCredential(decoded)
}

func streamHasJSONCredential(text string) bool {
	text = strings.TrimLeft(text, "\ufeff \t\r\n")
	return jsonLooking(text) && json.Valid([]byte(text)) && signing.HasJSONCredential(text, nil)
}

// UnsafeFaultLabel checks a public label using the fault-state decoded-value screen.
func UnsafeFaultLabel(sensitive *signing.Sensitive, value string) bool {
	// Labels are short words; only recognised compression headers are inflated, so
	// ordinary IDs that happen to decode as Base64 are not mistaken for opaque data.
	if value == "" {
		return false
	}
	screen := func(text string) bool {
		return screenPreview(sensitive, max(bodyPreviewLimit, len(text)), false, false, true, false)(text)
	}
	if screen(value) {
		return true
	}
	remaining := 4 << 10
	for depth := 0; strings.ContainsRune(value, '%'); depth++ {
		if depth == 3 || len(value) > remaining {
			return true
		}
		remaining -= len(value)
		decoded, err := url.PathUnescape(value)
		if err != nil || decoded == value {
			break
		}
		if len(decoded) > remaining || screen(decoded) {
			return true
		}
		value = decoded
	}
	return false
}

// UnsafeMismatchValue screens decoded text and JSON members without probing compressed data.
func UnsafeMismatchValue(sensitive *signing.Sensitive, value string) bool {
	return screenPreview(sensitive, max(bodyPreviewLimit, len(value)), true, false, false, false)(value)
}

func previewScreen(sensitive *signing.Sensitive, limit int, jsonMembers bool) func(string) bool {
	return screenPreview(sensitive, limit, jsonMembers, true, true, true)
}

func matchesPreviewBearer(text string) bool {
	for depth := 0; ; depth++ {
		if signing.MatchesBearerHeader(text) {
			return true
		}
		if !strings.ContainsAny(text, "%&") {
			return false
		}
		decoded := decodePreviewPercent(text)
		if decoded != text && signing.MatchesBearerHeader(decoded) {
			return true
		}
		decoded = html.UnescapeString(decoded)
		if decoded == text {
			return false
		}
		if depth == 8 {
			return true
		}
		text = decoded
	}
}

func decodePreviewPercent(text string) string {
	var out strings.Builder
	var byteValue [1]byte
	last := 0
	for i := 0; i+2 < len(text); i++ {
		if text[i] != '%' {
			continue
		}
		if _, err := hex.Decode(byteValue[:], []byte(text[i+1:i+3])); err != nil {
			continue
		}
		if last == 0 {
			out.Grow(len(text) - 2)
		}
		out.WriteString(text[last:i])
		out.WriteByte(byteValue[0])
		i += 2
		last = i + 1
	}
	if last == 0 {
		return text
	}
	out.WriteString(text[last:])
	return out.String()
}

func screenPreview(sensitive *signing.Sensitive, limit int, jsonMembers, speculative, compression, bearerHeaders bool) func(string) bool {
	remaining := 8 * limit
	// Folded runs and standalone words each get one bounded lexical pass.
	standalone := 5 * limit
	var scratch [8 * bodyPreviewLimit]byte
	decoded := scratch[:0]
	var inflate boundedinflate.Decoder
	var screen func(string, int) bool
	scanInflated := func(text string, depth int) bool {
		return utf8.ValidString(text) && safePreview(text, func(value string) bool {
			return screen(value, depth)
		}, false)
	}
	screen = func(text string, depth int) bool {
		if sensitive != nil && sensitive.Matches(text) || bearerHeaders && matchesPreviewBearer(text) {
			return true
		}
		if !utf8.ValidString(text) {
			return false
		}
		if jsonMembers {
			remaining -= len(text)
			if remaining < 0 || streamHasJSONCredential(text) {
				return true
			}
		}
		if signing.MatchesCredential(text) {
			return true
		}
		unsafeToken := func(token string, work *int) bool {
			*work -= len(token)
			if *work < 0 {
				return true
			}
			token = previewBase64Alphabet.Replace(token)
			// A folded run can include a prefix before the encoded value.
			for offset := 0; offset < 4 && offset+2 <= len(token); offset++ {
				part := token[offset:]
				if len(part)%4 == 1 {
					part = part[:len(part)-1]
				}
				*work -= len(part)
				if *work < 0 {
					return true
				}
				var err error
				decoded, err = base64.RawStdEncoding.AppendDecode(decoded[:0], []byte(part))
				if err != nil {
					continue
				}
				data := string(decoded)
				if strings.HasPrefix(data, "\xff\xfe") || strings.HasPrefix(data, "\xfe\xff") {
					return true
				}
				if sensitive != nil && sensitive.Matches(data) ||
					bearerHeaders && matchesPreviewBearer(data) || utf8.ValidString(data) && signing.MatchesCredential(data) {
					return true
				}
				jsonText := strings.TrimPrefix(data, "\ufeff")
				if utf8.ValidString(jsonText) && jsonLooking(jsonText) && json.Valid([]byte(jsonText)) {
					remaining -= len(data)
					if jsonMembers && utf8.ValidString(jsonText) {
						remaining -= len(jsonText)
						if remaining < 0 || signing.HasJSONCredential(jsonText, nil) {
							return true
						}
					}
					if remaining < 0 || depth >= 8 || !safePreviewJSON(jsonText, func(value string) bool {
						return screen(value, depth+1)
					}) {
						return true
					}
				}
				if compression && !inflate.Scan(data, &remaining, depth+1, speculative && offset == 0 && len(part) == len(token) && boundedinflate.SpeculativeBase64(part), scanInflated) {
					return true
				}
			}
			return false
		}
		for text != "" {
			match := previewBase64Run.FindStringIndex(text)
			if match == nil {
				break
			}
			token := text[match[0]:match[1]]
			text = text[match[1]:]
			if unsafeToken(token, &remaining) {
				return true
			}
			if strings.ContainsAny(token, " \t\r\n\f") {
				for part := range strings.FieldsSeq(token) {
					if unsafeToken(part, &standalone) {
						return true
					}
				}
			}
		}
		return false
	}
	return func(text string) bool { return screen(text, 0) }
}

func safeStreamPreview(sensitive *signing.Sensitive, preview string) bool {
	return safeStreamPreviewWithJSON(sensitive, preview, false)
}

func safeWebSocketPreview(sensitive *signing.Sensitive, preview string) bool {
	payload, privateNamespace := signing.SocketIOJSONPayload(preview)
	return !privateNamespace && safeStreamPreviewWithJSON(sensitive, preview, true) && !streamHasJSONCredential(payload)
}

func safeStreamPreviewWithJSON(sensitive *signing.Sensitive, preview string, jsonMembers bool) bool {
	if len(preview) > bodyPreviewLimit || jsonMembers && !utf8.ValidString(preview) {
		return false
	}
	unsafe := previewScreen(sensitive, bodyPreviewLimit, jsonMembers)
	return safePreview(preview, func(text string) bool {
		if strings.ContainsRune(text, '%') {
			if decoded, err := url.PathUnescape(text); err != nil || decoded != text && unsafe(decoded) {
				return true
			}
		}
		return unsafe(text)
	}, false)
}

func jsonLooking(text string) bool {
	trimmed := strings.TrimLeft(text, " \t\r\n")
	return trimmed != "" && strings.ContainsRune("{[\"", rune(trimmed[0]))
}

func safePreview(preview string, unsafe func(string) bool, plainText bool) bool {
	if unsafe(preview) {
		return false
	}
	if !strings.ContainsRune(preview, '\\') {
		return true
	}
	preview = strings.TrimPrefix(preview, "\ufeff")
	if plainText && !jsonLooking(preview) {
		return safeEmbeddedPreviewStrings(preview, unsafe)
	}
	if !json.Valid([]byte(preview)) {
		return false
	}
	return safePreviewJSON(preview, unsafe)
}

// The caller has already bounded the preview length.
func safeEmbeddedPreviewStrings(preview string, unsafe func(string) bool) bool {
	if !strings.ContainsRune(preview, '"') {
		// Literal backslashes in plain text, such as Windows paths, are not necessarily escapes.
		for i := 0; i+1 < len(preview); i++ {
			if preview[i] == '\\' && strings.ContainsRune(`"\/bfnrtu`, rune(preview[i+1])) {
				return false
			}
		}
		return true
	}
	for {
		start := strings.IndexByte(preview, '"')
		if start < 0 {
			return !strings.ContainsRune(preview, '\\')
		}
		if strings.ContainsRune(preview[:start], '\\') {
			return false
		}
		decoder := json.NewDecoder(strings.NewReader(preview[start:]))
		var text string
		if decoder.Decode(&text) != nil || unsafe(text) || strings.ContainsRune(text, '\\') {
			return false
		}
		preview = preview[start+int(decoder.InputOffset()):]
	}
}

func safePreviewJSON(preview string, unsafe func(string) bool) bool {
	decoder := json.NewDecoder(strings.NewReader(preview))
	decoder.UseNumber()
	for {
		token, err := decoder.Token()
		if err != nil {
			return err == io.EOF
		}
		if text, ok := token.(string); ok && (unsafe(text) || strings.ContainsRune(text, '\\')) {
			return false
		}
	}
}

func safeSigningEvent(sensitive *signing.Sensitive, data json.RawMessage, metadata uint32) json.RawMessage {
	faultState := metadata&previewMetadataFaultState != 0
	protected := faultState || sensitive.Active() || metadata&previewMetadataProtected != 0
	if !protected && metadata&(previewMetadataSSE|previewMetadataWS|previewMetadataGRPC) == 0 &&
		!bytes.Contains(data, []byte(`"path":`)) && !bytes.Contains(data, []byte(`"body_snippet":`)) &&
		!bytes.Contains(data, []byte(`"run_id":`)) && !bytes.Contains(data, []byte(`"rule_id":`)) && !bytes.Contains(data, []byte(`"fault_id":`)) {
		return data
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var event any
	if decoder.Decode(&event) != nil {
		return json.RawMessage("null")
	}
	changed := false
	if protected && metadata&(previewMetadataReplayTrailersIncomplete|previewMetadataRequestTrailersIncomplete) != 0 {
		if fields, ok := event.(map[string]any); ok {
			if _, ok := fields["path"]; ok {
				fields["path"] = "[redacted]"
			}
			delete(fields, "rule_id")
			delete(fields, "secret_env")
			delete(fields, "service")
			delete(fields, "deadline_ms")
			delete(fields, "method")
			delete(fields, "body_snippet")
			delete(fields, "request_headers")
			delete(fields, "host")
			delete(fields, "run_id")
			changed = true
		}
	}
	if protected && metadata&previewMetadataGRPC != 0 {
		if fields, ok := event.(map[string]any); ok {
			service, _ := fields["service"].(string)
			method, _ := fields["method"].(string)
			path := (&url.URL{Path: "/" + service + "/" + method}).EscapedPath()
			if (service != "" || method != "") && (sensitive.UnsafeRequestURI(path) ||
				sensitive.UnsafeRequestURI(service) || sensitive.UnsafeRequestURI(method)) {
				fields["service"], fields["method"] = "", ""
				changed = true
			}
		}
	}
	var scrub func(any) any
	scrub = func(value any) any {
		switch v := value.(type) {
		case string:
			if faultState && UnsafeFaultLabel(sensitive, v) || !faultState && sensitive.Matches(v) {
				changed = true
				return nil
			}
		case json.Number:
			if sensitive.Matches(string(v)) {
				changed = true
				return nil
			}
		case map[string]any:
			for key, item := range v {
				if protected && (faultState && UnsafeFaultLabel(sensitive, key) || !faultState && sensitive.Matches(key)) {
					changed = true
					delete(v, key)
				} else if text, ok := item.(string); ok && (key == "run_id" || key == "rule_id" || key == "fault_id") && UnsafeFaultLabel(sensitive, text) {
					changed = true
					delete(v, key)
				} else if text, ok := item.(string); key == "body_snippet" && ok {
					scannable := metadata&previewMetadataScannable != 0
					form := metadata&previewMetadataForm != 0
					plainText := metadata&previewMetadataPlainText != 0
					declaredJSON := metadata&previewMetadataJSON != 0
					polling := metadata&previewMetadataPolling != 0
					if !scannable || !safeMediaBodyPreview(sensitive, text, form, plainText, declaredJSON, polling) {
						changed = true
						delete(v, key)
					}
				} else if key == "path" && ok {
					path := signing.RedactQuery(text)
					if sensitive.UnsafeRequestURI(path) {
						path = "[redacted]"
					}
					if path != text {
						changed = true
						v[key] = path
					}
				} else if metadata&previewMetadataGRPC != 0 && ok && key == "grpc_message" {
					if unsafeGRPCMessage(sensitive, text) {
						changed = true
						delete(v, key)
					}
				} else if metadata&previewMetadataGRPC != 0 && ok && text == "" && (key == "service" || key == "method") {
					continue
				} else if metadata&previewMetadataSSE != 0 && (key == "event" || key == "id" || key == "preview" || key == "terminal") {
					clipped := previewMetadataSSEClipped
					switch key {
					case "event":
						clipped = previewMetadataSSEEventClipped
					case "id":
						clipped = previewMetadataSSEIDClipped
					}
					if metadata&clipped != 0 || ok && !safeStreamPreviewWithJSON(sensitive, text, true) {
						changed = true
						delete(v, key)
					}
				} else if key == "preview" && ok && metadata&previewMetadataWS != 0 {
					if text != "" && (metadata&previewMetadataWSComplete == 0 || !safeWebSocketPreview(sensitive, text)) {
						changed = true
						delete(v, key)
					}
				} else if !protected {
					continue
				} else {
					v[key] = scrub(item)
					if key == "request_headers" || key == "response_headers" {
						shift := previewMetadataRequestHeaderShift
						if key == "response_headers" {
							shift = previewMetadataResponseHeaderShift
						}
						clipped := (metadata >> shift) & ((1 << len(inspectorHeaderNames)) - 1)
						if headers, ok := item.(map[string]any); ok {
							for i, name := range inspectorHeaderNames {
								text, present := headers[name].(string)
								if present && (clipped&(1<<i) != 0 || !safeInspectorHeader(sensitive, name, text)) {
									changed = true
									delete(headers, name)
								}
							}
						}
					}
				}
			}
		case []any:
			for i, item := range v {
				v[i] = scrub(item)
			}
		}
		return value
	}
	event = scrub(event)
	if !changed {
		return data
	}
	clean, err := json.Marshal(event)
	if err != nil {
		return json.RawMessage("null")
	}
	return clean
}
