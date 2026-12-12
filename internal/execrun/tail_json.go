package execrun

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

// Track JSON containers across the bounded tail's eviction boundary.
type tailJSON struct {
	depth   int
	quoted  bool
	escaped bool
}

func (s *tailJSON) advance(p []byte) {
	for _, c := range p {
		if s.quoted {
			if c == '\n' || c == '\r' {
				*s = tailJSON{}
			} else if s.escaped {
				s.escaped = false
			} else if c == '\\' {
				s.escaped = true
			} else if c == '"' {
				s.quoted = false
			}
			continue
		}
		switch c {
		case '"':
			if s.depth > 0 {
				s.quoted = true
			}
		case '{', '[':
			s.depth++
		case '}', ']':
			if s.depth > 0 {
				s.depth--
			}
		}
	}
}

var partialJSONMember = regexp.MustCompile(`"(?:[^"\\\r\n]|\\[^\r\n])*"[ \t\r\n]*:`)

func unsafeTailJSON(record []byte) bool {
	if json.Valid(record) {
		return signing.HasJSONCredential(string(record), nil)
	}
	// A damaged record can expose a private JWK member before its type is known.
	for {
		match := partialJSONMember.FindIndex(record)
		if match == nil {
			return false
		}
		var name string
		quoted := bytes.TrimRight(record[match[0]:match[1]-1], " \t\r\n")
		if json.Unmarshal(quoted, &name) == nil && (signing.SensitiveJSONMember(name, "") || signing.PossiblePrivateJWKMember(name)) {
			return true
		}
		record = record[match[1]:]
	}
}

func screenTailJSON(state tailJSON, b []byte) ([]byte, bool) {
	var clean []byte
	lost := state.depth > 0
	keep, start := 0, -1
	if state.depth > 0 {
		start = 0
	}
	clipped := false
	for i, c := range b {
		if state.depth == 0 && (c == '{' || c == '[') {
			start = i
		}
		state.advance(b[i : i+1])
		if start >= 0 && state.depth == 0 {
			if lost || unsafeTailJSON(b[start:i+1]) {
				clean = append(clean, b[keep:start]...)
				keep = i + 1
				clipped = true
			}
			lost = false
			start = -1
		}
	}
	if start >= 0 && (lost || unsafeTailJSON(b[start:])) {
		clean = append(clean, b[keep:start]...)
		keep = len(b)
		clipped = true
	}
	if !clipped {
		return b, false
	}
	return append(clean, b[keep:]...), true
}

func screenImportedTail(text *string, truncated, boundaryVerified *bool) {
	if clean, clipped := screenReportJSON(tailJSON{}, tailAssignment{}, []byte(*text)); clipped {
		*text, *truncated, *boundaryVerified = strings.TrimSpace(string(clean)), true, true
	}
	screenImportedHeaders(text, truncated, boundaryVerified)
}
