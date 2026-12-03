package execrun

import (
	"bytes"
	"strings"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

// Keep the field name or its classification when the start of a line is evicted.
type tailAssignment struct {
	name                    [128]byte
	n                       int
	spaced, done, sensitive bool
}

func (a *tailAssignment) scan(p []byte) {
	if a.sensitive {
		return
	}
	for {
		part, rest, found := bytes.Cut(p, []byte{'\r'})
		a.scanName(part)
		if !found || a.sensitive {
			return
		}
		*a = tailAssignment{}
		p = rest
	}
}

func (a *tailAssignment) scanName(p []byte) {
	if a.done {
		return
	}
	for _, c := range p {
		switch {
		case c == '=' || c == ':':
			// shortcut: withhold overlong field names rather than guessing.
			a.sensitive = a.n > len(a.name) || signing.SensitiveQueryName(string(a.name[:a.n]))
			a.done = true
			return
		case c == ' ' || c == '\t':
			a.spaced = a.n != 0
		case !a.spaced && (c|0x20 >= 'a' && c|0x20 <= 'z' || c >= '0' && c <= '9' || c >= 0x80 || strings.IndexByte("-_.[]", c) >= 0):
			if a.n < len(a.name) {
				a.name[a.n] = c
			}
			a.n = min(a.n+1, len(a.name)+1)
		default:
			a.done = true
			return
		}
	}
}

func (a *tailAssignment) advance(p []byte) {
	if i := bytes.LastIndexByte(p, '\n'); i >= 0 {
		*a = tailAssignment{}
		p = p[i+1:]
	}
	a.scan(p)
}

func screenReportJSON(j tailJSON, a tailAssignment, raw []byte) ([]byte, bool) {
	b, clipped := screenTailJSON(j, raw)
	if clipped {
		// A JSON splice can obscure the original line boundary or leave only a value suffix.
		for len(raw) != 0 {
			line, rest, _ := bytes.Cut(raw, []byte{'\n'})
			a.scan(line)
			if a.sensitive {
				return nil, true
			}
			a = tailAssignment{}
			raw = rest
		}
	}
	return b, clipped
}
