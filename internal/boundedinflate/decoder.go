// Package boundedinflate decodes bounded, single-stream gzip, zlib and DEFLATE data.
package boundedinflate

import (
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"
	"strings"
	"unicode/utf8"
)

// IsZlib reports whether data starts with a valid zlib header.
func IsZlib(data string) bool {
	return len(data) >= 2 && data[0]&15 == 8 && data[0]>>4 <= 7 && (int(data[0])*256+int(data[1]))%31 == 0
}

// Embedded recognizes compression with a header or an uncompressed DEFLATE block.
func Embedded(data string) string {
	switch {
	case strings.HasPrefix(data, "\x1f\x8b"):
		return "gzip"
	case IsZlib(data):
		return "zlib"
	case len(data) >= 5 && data[0]&6 == 0 && data[1]^data[3] == 0xff && data[2]^data[4] == 0xff:
		return "deflate"
	default:
		return ""
	}
}

// MayBeRaw reports whether data starts like a compressed raw DEFLATE block.
func MayBeRaw(data string) bool {
	return len(data) >= 4 && (data[0]&6 == 2 || data[0]&6 == 4)
}

// SpeculativeBase64 reports whether an unpadded token is eligible for raw DEFLATE probing.
func SpeculativeBase64(value string) bool {
	if len(value) < 8 {
		return false
	}
	mask := 0
	switch len(value) % 4 {
	case 2:
		mask = 15
	case 3:
		mask = 3
	}
	return mask == 0 || strings.IndexByte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/", value[len(value)-1])&mask == 0
}

// Decoder reuses the raw DEFLATE reader across probes.
type Decoder struct {
	flate io.ReadCloser
}

// Decode returns at most limit+1 bytes and indicates unconsumed input separately.
func (d *Decoder) Decode(data, encoding string, limit int) (raw []byte, trailing bool, err error) {
	source := strings.NewReader(data)
	var reader io.ReadCloser
	switch encoding {
	case "gzip":
		var g *gzip.Reader
		g, err = gzip.NewReader(source)
		if err == nil {
			g.Multistream(false)
			reader = g
		}
	case "zlib":
		reader, err = zlib.NewReader(source)
	case "deflate":
		if d.flate == nil {
			d.flate = flate.NewReader(source)
		} else {
			_ = d.flate.(flate.Resetter).Reset(source, nil)
		}
		reader = d.flate
	default:
		return nil, false, errors.New("unsupported compression")
	}
	if err != nil {
		return nil, false, err
	}
	raw, err = io.ReadAll(io.LimitReader(reader, int64(limit)+1))
	if closeErr := reader.Close(); err == nil {
		err = closeErr
	}
	return raw, source.Len() != 0, err
}

// TruncatedRaw distinguishes plausible incomplete streams from incidental byte matches.
func TruncatedRaw(raw []byte, err error) bool {
	if err != io.ErrUnexpectedEOF || len(raw) < 16 || !utf8.Valid(raw) {
		return false
	}
	printable := 0
	for _, c := range raw {
		if c >= 0x20 && c < 0x7f || c == '\n' || c == '\r' || c == '\t' {
			printable++
		}
	}
	return printable >= len(raw)-len(raw)/10
}

// Scan inspects nested streams; false means unsafe content or a scan could not finish.
func (d *Decoder) Scan(data string, remaining *int, depth int, speculative bool, visit func(string, int) bool) bool {
	return d.scan(data, remaining, depth, speculative, false, visit)
}

func (d *Decoder) scan(data string, remaining *int, depth int, speculative, nested bool, visit func(string, int) bool) bool {
	plain := func() bool { return !nested || visit(data, depth-1) }
	encoding := Embedded(data)
	recognized := encoding != ""
	if !recognized {
		if !speculative || !MayBeRaw(data) {
			return plain()
		}
		encoding = "deflate"
	}
	if depth > 8 {
		return false
	}
	limit := min(*remaining, 4<<20)
	raw, trailing, err := d.Decode(data, encoding, limit)
	if len(raw) > limit {
		return false
	}
	*remaining -= len(raw)
	if err != nil {
		if len(raw) != 0 {
			visit(string(raw), depth)
			return false
		}
		return !recognized && plain()
	}
	if !recognized && len(raw) == 0 && !strings.HasPrefix(data, "\x03\x00") {
		return plain()
	}
	if trailing {
		return false
	}
	return d.scan(string(raw), remaining, depth+1, true, true, visit)
}
