package tape

import (
	"bytes"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/textproto"
	"net/url"
	"strings"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

func scanExportMultipart(body, media, boundary, field string, normalized *string, redact bool, depth int, budget *scanBudget) error {
	blocked := func() error { return &ExportBlockedError{Kind: "unscannable_encoding", Field: field} }
	if budget == nil || budget.remaining < 0 || depth < 0 || depth > 8 || len(body) > 4<<20 || len(boundary) == 0 || len(boundary) > 70 || media == "multipart/digest" {
		return blocked()
	}
	if len(body) > budget.remaining/32 {
		return blocked()
	}
	budget.remaining -= len(body) * 32
	delimiter := "--" + boundary
	closingDelimiter := delimiter + "--"
	first, _, _ := strings.Cut(body, "\n")
	first = strings.TrimSuffix(first, "\r")
	if !strings.HasPrefix(first, delimiter) || (strings.Trim(first[len(delimiter):], " \t") != "" && strings.Trim(first[len(delimiter):], " \t") != "--") {
		return blocked()
	}
	closed := false
	for rest := body; rest != ""; {
		line, next, _ := strings.Cut(rest, "\n")
		line = strings.TrimSuffix(line, "\r")
		if strings.HasPrefix(line, closingDelimiter) && strings.Trim(line[len(closingDelimiter):], " \t") == "" {
			if strings.Trim(next, " \t\r\n\v\f") != "" {
				return blocked()
			}
			closed = true
			break
		}
		rest = next
	}
	if !closed {
		return blocked()
	}
	type part struct {
		body, raw, contentType           string
		headers                          textproto.MIMEHeader
		charsetField, formValue, csvHint bool
	}
	var parts []part
	var charset string
	charsetSeen := false
	headersChanged := false
	r := multipart.NewReader(strings.NewReader(body), boundary)
	for {
		p, err := r.NextRawPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return blocked()
		}
		ct := p.Header.Get("Content-Type")
		if media == "multipart/byteranges" && ct == "" {
			return blocked()
		}
		for k, values := range p.Header {
			switch strings.ToLower(k) {
			case "content-disposition", "content-type", "content-range", "content-transfer-encoding", "content-encoding", "grpc-encoding", "transfer-encoding":
				if len(values) != 1 || strings.TrimSpace(values[0]) == "" {
					return blocked()
				}
			}
			for i, v := range values {
				nameField := field + ".part.headers"
				locationHeader := strings.EqualFold(k, "Location") || strings.EqualFold(k, "Content-Location")
				clean, _, err := scanExportHeader(k, v, nameField, false, budget)
				if e, ok := err.(*ExportBlockedError); ok && e.Kind == "credential_form" && redact && locationHeader {
					if _, _, err = scanTextDepth(v, nameField+".form", false, 0, budget); err == nil {
						clean, _, err = scanExportHeader(k, v, nameField, true, budget)
					}
				}
				if e, ok := err.(*ExportBlockedError); ok && e.Kind == "credential_form" && redact && signing.SensitiveHeader(k) {
					clean, err = "REDACTED", nil
				}
				if err != nil {
					if e, ok := err.(*ExportBlockedError); ok && (e.Kind == "unsupported_encoding" || e.Kind == "unscannable_encoding") {
						return blocked()
					}
					return err
				}
				if locationHeader {
					location, err := url.Parse(v)
					if err != nil || location.User != nil || location.Opaque != "" || strings.ContainsRune(v, '\\') || strings.HasPrefix(v, "///") {
						return unsupportedBody(nameField)
					}
					clean = signing.RedactURL(v)
					if clean != v && !redact {
						return &ExportBlockedError{Kind: "credential_form", Field: nameField}
					}
				}
				if clean != v {
					if media == "multipart/signed" {
						return blocked()
					}
					values[i], headersChanged = clean, true
				}
			}
		}
		for _, name := range []string{"Grpc-Encoding", "Transfer-Encoding"} {
			if enc := strings.TrimSpace(p.Header.Get(name)); enc != "" && !strings.EqualFold(enc, "identity") {
				return blocked()
			}
		}
		transfer := strings.ToLower(strings.TrimSpace(p.Header.Get("Content-Transfer-Encoding")))
		switch transfer {
		case "", "binary", "8bit", "7bit", "quoted-printable":
		default:
			return blocked()
		}
		limit := 4 << 20
		if budget.remaining < limit {
			limit = budget.remaining
		}
		if limit < 0 {
			return blocked()
		}
		raw, err := io.ReadAll(io.LimitReader(p, int64(limit)+1))
		if err != nil || len(raw) > limit {
			return blocked()
		}
		budget.remaining -= len(raw)
		data := raw
		if transfer == "quoted-printable" {
			if len(raw) > budget.remaining {
				return blocked()
			}
			data, err = io.ReadAll(quotedprintable.NewReader(bytes.NewReader(raw)))
			if err != nil {
				return blocked()
			}
			budget.remaining -= len(data)
		}
		var isCharset, formValue, csvHint bool
		if disposition := p.Header.Get("Content-Disposition"); disposition != "" {
			kind, params, err := mime.ParseMediaType(disposition)
			if err != nil {
				return blocked()
			}
			if media == "multipart/form-data" && kind == "form-data" && len(data) != 0 && signing.SensitiveQueryName(params["name"]) {
				return &ExportBlockedError{Kind: "credential_form", Field: field}
			}
			_, file := params["filename"]
			csvHint = file && ct == "" && strings.HasSuffix(strings.ToLower(params["filename"]), ".csv")
			formValue = media == "multipart/form-data" && kind == "form-data" && params["name"] != "" && !file
			if media == "multipart/form-data" && kind == "form-data" && params["name"] == "_charset_" {
				if charsetSeen {
					return blocked()
				}
				isCharset = true
				charsetSeen = true
				charset = strings.ToLower(strings.TrimSpace(string(data)))
				switch charset {
				case "utf-8", "utf8", "us-ascii", "ascii", "utf-16", "utf-16le", "utf-16be":
				default:
					return blocked()
				}
			}
		}
		rawBody := string(raw)
		decoded := rawBody
		if transfer == "quoted-printable" {
			decoded = string(data)
		}
		parts = append(parts, part{decoded, rawBody, ct, p.Header, isCharset, formValue, csvHint})
	}
	changed := headersChanged
	for i := range parts {
		p := &parts[i]
		inherited := charset
		if p.charsetField {
			inherited = ""
		}
		previousFormValue := budget.multipartFormValue
		budget.multipartFormValue = p.formValue && !p.charsetField
		previousPartial := budget.partialBody
		_, hasRange := p.headers["Content-Range"]
		budget.partialBody = previousPartial || media == "multipart/byteranges" || hasRange
		clean, c, err := scanExportBodyBytes(p.body, p.contentType, p.headers.Get("Content-Encoding"), "", inherited, field, redact, depth+1, budget)
		if err == nil && p.csvHint {
			var csvChanged bool
			clean, csvChanged, err = scanExportBodyBytes(clean, "text/csv", "", "", inherited, field, redact, depth+1, budget)
			c = c || csvChanged
		}
		budget.multipartFormValue = previousFormValue
		budget.partialBody = previousPartial
		if err != nil {
			return err
		}
		if c {
			if media == "multipart/signed" || strings.Contains(clean, delimiter) {
				return blocked()
			}
			p.raw, changed = clean, true
			for _, name := range [...]string{"Content-Encoding", "Content-Transfer-Encoding", "Content-Length", "Content-Md5", "Content-Digest", "Repr-Digest", "Digest", "Etag"} {
				p.headers.Del(name)
			}
			if media, params, _ := mime.ParseMediaType(p.contentType); exportCompressionMedia(media) != "" {
				p.headers.Del("Content-Type")
				if decoded := exportDecodedMedia(params); decoded != "" {
					p.headers.Set("Content-Type", decoded)
				}
			}
		}
	}
	if changed {
		var rebuilt strings.Builder
		w := multipart.NewWriter(&rebuilt)
		if err := w.SetBoundary(boundary); err != nil {
			return blocked()
		}
		for _, p := range parts {
			part, err := w.CreatePart(p.headers)
			if err != nil || len(p.raw) > maxCassetteBody-rebuilt.Len() {
				return blocked()
			}
			if _, err := io.WriteString(part, p.raw); err != nil {
				return blocked()
			}
		}
		if err := w.Close(); err != nil || rebuilt.Len() > maxCassetteBody {
			return blocked()
		}
		*normalized = rebuilt.String()
	}
	return nil
}
