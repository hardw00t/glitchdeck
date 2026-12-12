package execrun

import (
	"bytes"
	"strings"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

const opaqueAssignmentValue = 0xff

// Keep assignment classification and value state when the start is evicted.
type tailAssignment struct {
	name                         [128]byte
	n                            int
	spaced, done, declared       bool
	sensitive, value, credential bool
	started, gap                 bool
	tracePending, traceSeen      bool
	quote                        byte
	escaped, dollar, ansi        bool
}

func (a *tailAssignment) scan(p []byte) {
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case c == '\r' && !a.value:
			*a = tailAssignment{sensitive: a.sensitive}
		case a.tracePending:
			a.tracePending = false
			a.done = c != ' '
		case c == '+' && a.n == 0 && !a.spaced && !a.declared && !a.traceSeen:
			a.tracePending, a.traceSeen = true, true
		case a.value:
			a.scanValue(c)
		case a.done:
			next := bytes.IndexByte(p[i:], '\r')
			if next < 0 {
				return
			}
			i += next - 1
		case c == '=' || c == ':':
			name := a.word()
			if a.declared && c == '=' {
				name = strings.TrimSuffix(name, "+")
			}
			// shortcut: withhold overlong field names rather than guessing.
			a.credential = a.n > len(a.name) || signing.SensitiveEnvName(name)
			a.sensitive = a.sensitive || a.credential
			a.value = a.credential || a.declared
			a.done = !a.value
		case c == ' ' || c == '\t':
			a.endWord()
		case (!a.spaced || a.declared) && (c|0x20 >= 'a' && c|0x20 <= 'z' || c >= '0' && c <= '9' || c >= 0x80 ||
			strings.IndexByte("-_.[]", c) >= 0 || c == '+' && a.declared):
			if a.spaced {
				a.n, a.spaced = 0, false
			}
			if a.n < len(a.name) {
				a.name[a.n] = c
			}
			a.n = min(a.n+1, len(a.name)+1)
		default:
			a.done = true
		}
	}
}

func (a *tailAssignment) word() string {
	return strings.TrimPrefix(string(a.name[:min(a.n, len(a.name))]), "\ufeff")
}

func (a *tailAssignment) endWord() {
	if a.n == 0 || a.spaced {
		return
	}
	word := a.word()
	if !a.declared {
		switch word {
		case "declare", "typeset", "export", "local", "readonly":
			a.declared, a.n = true, 0
			return
		}
	} else if len(word) > 1 && (word[0] == '-' || word[0] == '+') {
		a.n = 0
		return
	}
	if word == "" {
		a.n = 0
		return
	}
	a.spaced = true
}

func (a *tailAssignment) scanValue(c byte) {
	if a.quote == opaqueAssignmentValue {
		return
	}
	if c == '\r' {
		return
	}
	if a.escaped {
		a.escaped, a.dollar = false, false
		return
	}
	if a.quote != '\'' && (c == '`' || a.dollar && (c == '(' || c == '{') ||
		c == '(' && a.declared && !a.started) {
		// shortcut: withhold compound shell values rather than guess nested boundaries.
		a.quote, a.sensitive, a.credential = opaqueAssignmentValue, true, true
		return
	}
	if a.quote != 0 {
		switch {
		case c == a.quote:
			a.quote, a.ansi = 0, false
		case c == '\\' && (a.quote != '\'' || !a.declared || a.ansi):
			a.escaped = true
			return
		}
		a.dollar = a.quote == '"' && c == '$'
		return
	}
	switch c {
	case ' ', '\t':
		if a.declared {
			*a = tailAssignment{declared: true, sensitive: a.sensitive}
		} else {
			a.gap, a.dollar = true, false
		}
		return
	case '#':
		if a.gap {
			a.value, a.done = false, true
			return
		}
	case '\'', '"':
		a.quote, a.ansi = c, a.dollar && c == '\''
	case '\\':
		a.escaped = true
		return
	}
	a.dollar, a.started, a.gap = c == '$', true, false
}

func (a *tailAssignment) finishLine() bool {
	sensitive := a.sensitive
	if a.value && (a.quote != 0 || a.escaped) {
		a.sensitive, a.escaped = a.credential, false
	} else {
		*a = tailAssignment{}
	}
	return sensitive
}

func (a *tailAssignment) advance(p []byte) {
	for len(p) != 0 {
		line, rest, found := bytes.Cut(p, []byte{'\n'})
		a.scan(line)
		if !found {
			return
		}
		a.finishLine()
		p = rest
	}
}

func screenReportJSON(j tailJSON, a tailAssignment, raw []byte) ([]byte, bool) {
	b, clipped := screenTailJSON(j, raw)
	if clipped {
		// A JSON splice can obscure the original line boundary or leave only a value suffix.
		for len(raw) != 0 {
			line, rest, _ := bytes.Cut(raw, []byte{'\n'})
			a.scan(line)
			if a.finishLine() {
				return nil, true
			}
			raw = rest
		}
	}
	return b, clipped
}
