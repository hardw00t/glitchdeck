package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/signing"
)

func (p *Proxy) SigningSensitive() *signing.Sensitive { return p.signingSensitive.Load() }

func (p *Proxy) signingEnabled() bool {
	return p.options.SigningEnabled || p.signingConfigured.Load()
}

func (p *Proxy) signingPreview(body string, complete bool) string {
	if !p.signingEnabled() {
		return body
	}
	if !complete {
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

func scannablePreview(r *http.Request) bool {
	return previewEncodingUnambiguous(r.Header) && !unscannableEncoding(r.Header, r.TransferEncoding) &&
		scannablePreviewRepresentation(r.Header.Get("Content-Encoding"), r.Header.Get("Content-Type"))
}

func scannablePreviewRepresentation(encoding, contentType string) bool {
	if encoding = strings.TrimSpace(encoding); encoding != "" && !strings.EqualFold(encoding, "identity") {
		return false
	}
	if contentType != "" {
		media, params, err := mime.ParseMediaType(contentType)
		if charset, ok := params["charset"]; ok && !strings.EqualFold(charset, "utf-8") && !strings.EqualFold(charset, "us-ascii") {
			return false
		}
		return err == nil && (media == "text/plain" || media == "application/x-www-form-urlencoded" ||
			media == "application/json" || strings.HasSuffix(media, "+json"))
	}
	return true
}

func (p *Proxy) resetSigningRegistry() {
	registry := new(signing.Sensitive)
	if p.bus != nil {
		p.bus.SetDataFilter(func(data json.RawMessage) json.RawMessage {
			return safeSigningEvent(registry, data)
		})
	}
	p.signingSensitive.Store(registry)
}

func registerSigningKeys(cfg *fault.Config, registry *signing.Sensitive) {
	for _, rule := range cfg.Rules {
		if value, ok := rule.Fault.Params["signing"]; ok && rule.Enabled && rule.Fault.Type == "dup-webhook" {
			if config, err := signing.Parse(value, "fault.params.signing"); err == nil {
				config.ObserveSecret(registry)
			}
		}
	}
}

func safeBodyPreview(sensitive *signing.Sensitive, preview string) bool {
	if sensitive.Matches(preview) {
		return false
	}
	if !strings.ContainsRune(preview, '\\') {
		return true
	}
	if !json.Valid([]byte(preview)) {
		return false
	}
	decoder := json.NewDecoder(strings.NewReader(preview))
	decoder.UseNumber()
	for {
		token, err := decoder.Token()
		if err != nil {
			return err == io.EOF
		}
		if text, ok := token.(string); ok && (sensitive.Matches(text) || strings.ContainsRune(text, '\\')) {
			return false
		}
	}
}

func safeSigningEvent(sensitive *signing.Sensitive, data json.RawMessage) json.RawMessage {
	if !sensitive.Active() {
		return data
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	var event any
	if decoder.Decode(&event) != nil {
		return json.RawMessage("null")
	}
	changed := false
	var scrub func(any) any
	scrub = func(value any) any {
		switch v := value.(type) {
		case string:
			if sensitive.Matches(v) {
				changed = true
				return nil
			}
		case json.Number:
			if sensitive.Matches(string(v)) {
				changed = true
				return nil
			}
		case map[string]any:
			headers, _ := v["request_headers"].(map[string]any)
			encoding, _ := headers["Content-Encoding"].(string)
			media, _ := headers["Content-Type"].(string)
			for key, item := range v {
				if sensitive.Matches(key) {
					changed = true
					delete(v, key)
				} else if text, ok := item.(string); key == "body_snippet" && ok {
					if len(text) >= bodyPreviewLimit || !scannablePreviewRepresentation(encoding, media) ||
						!safeBodyPreview(sensitive, text) {
						changed = true
						delete(v, key)
					}
				} else {
					v[key] = scrub(item)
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
