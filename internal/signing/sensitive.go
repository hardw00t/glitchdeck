package signing

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"html"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/hardw00t/glitchdeck/internal/boundedinflate"
)

// Sensitive holds exact credentials and digests only in memory for one proxy session.
type Sensitive struct {
	mu                                 sync.RWMutex
	secrets, digests                   map[string]struct{}
	inheritedSecrets, inheritedDigests map[string]struct{}
	revision                           uint64
	secretOverflow, digestOverflow     bool
	inheritedDigestOverflow            bool
	capture                            *Sensitive
}

func (s *Sensitive) Active() bool {
	active, _ := s.State()
	return active
}

// State samples membership and its revision together for export validation.
func (s *Sensitive) State() (active bool, revision uint64) {
	if s == nil {
		return false, 0
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.secrets)+len(s.digests)+len(s.inheritedSecrets)+len(s.inheritedDigests) != 0 || s.secretOverflow || s.digestOverflow || s.inheritedDigestOverflow, s.revision
}

// WithRevision fences registry changes while publishing data screened at revision.
func (s *Sensitive) WithRevision(revision uint64, publish func() error) (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.revision != revision {
		return false, nil
	}
	return true, publish()
}

// StartCapture rotates the export guard without changing the telemetry history's guard.
func (s *Sensitive) StartCapture() *Sensitive {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.capture = &Sensitive{
		inheritedSecrets:        maps.Clone(s.secrets),
		secretOverflow:          s.secretOverflow,
		inheritedDigests:        maps.Clone(s.digests),
		inheritedDigestOverflow: s.digestOverflow || s.inheritedDigestOverflow,
	}
	return s.capture
}

func (s *Sensitive) StopCapture(capture *Sensitive) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.capture == capture {
		s.capture = nil
	}
}

// MergeFrom retains another registry's observations within this registry's limits.
func (s *Sensitive) MergeFrom(other *Sensitive) {
	if other == nil || s == other {
		return
	}
	other.mu.RLock()
	defer other.mu.RUnlock()
	for value := range other.secrets {
		s.addSecret(value)
	}
	for value := range other.inheritedSecrets {
		s.addSecret(value)
	}
	for value := range other.digests {
		s.addDigest(value)
	}
	for value := range other.inheritedDigests {
		s.addDigest(value)
	}
	secretOverflow := other.secretOverflow
	digestOverflow := other.digestOverflow || other.inheritedDigestOverflow
	if secretOverflow || digestOverflow {
		s.mu.Lock()
		if secretOverflow && !s.secretOverflow || digestOverflow && !s.digestOverflow {
			s.secretOverflow = s.secretOverflow || secretOverflow
			s.digestOverflow = s.digestOverflow || digestOverflow
			s.revision++
		}
		s.mu.Unlock()
	}
}

var retainedBase64Run = regexp.MustCompile(`[A-Za-z0-9+/_-]+(?:[ \t\r\n\f]+[A-Za-z0-9+/_-]+)*`)
var retainedBase64Alphabet = strings.NewReplacer("-", "+", "_", "/", " ", "", "\t", "", "\r", "", "\n", "", "\f", "")
var retainedQuotedString = regexp.MustCompile(`"(?:\\.|[^"\\])*"`)
var retainedMarkup = regexp.MustCompile(`<[A-Za-z/!?]`)

// EmbeddedJSON identifies a decoded document that needs a recursive string scan.
func EmbeddedJSON(text string) (string, bool) {
	text = strings.TrimPrefix(text, "\ufeff")
	trimmed := strings.TrimSpace(text)
	return text, (strings.ContainsRune(text, '\\') ||
		trimmed != "" && strings.ContainsRune("{[\"", rune(trimmed[0]))) && json.Valid([]byte(text))
}

// RetainMatchingFrom carries observations that occur in retained configuration.
func (s *Sensitive) RetainMatchingFrom(other *Sensitive, values []string) {
	if other == nil || s == other {
		return
	}
	other.mu.RLock()
	defer other.mu.RUnlock()
	retain := func(value string) {
		for secret := range other.secrets {
			if strings.Contains(value, secret) {
				s.addSecret(secret)
			}
		}
		for secret := range other.inheritedSecrets {
			if strings.Contains(value, secret) {
				s.addSecret(secret)
			}
		}
		overflow := other.digestOverflow || other.inheritedDigestOverflow
		if len(other.digests)+len(other.inheritedDigests) != 0 || overflow {
			scanDigests(value, func(digest string) bool {
				_, observed := other.digests[digest]
				_, inherited := other.inheritedDigests[digest]
				if observed || inherited || overflow {
					s.addDigest(digest)
				}
				return false
			})
		}
	}
	remaining := 64 << 20
	var inflate boundedinflate.Decoder
	var scan func(string, int) bool
	scan = func(value string, depth int) bool {
		if depth > 8 || len(value) > remaining {
			return false
		}
		remaining -= len(value)
		if strings.ContainsRune(value, '&') && html.UnescapeString(value) != value {
			return false
		}
		if retainedMarkup.MatchString(value) {
			return false
		}
		retain(value)
		var scratch [256]byte
		buf := scratch[:]
		scanToken := func(token string) bool {
			if len(token) > remaining {
				return false
			}
			remaining -= len(token)
			// A literal registered digest does not need a speculative DEFLATE probe.
			literalDigest := false
			if len(token) == 64 {
				digest := strings.ToLower(token)
				_, observed := other.digests[digest]
				_, inherited := other.inheritedDigests[digest]
				literalDigest = observed || inherited
			}
			token = retainedBase64Alphabet.Replace(token)
			for offset := 0; offset < 4 && offset+2 <= len(token); offset++ {
				part := token[offset:]
				if len(part)%4 == 1 {
					part = part[:len(part)-1]
				}
				if len(part) > remaining {
					return false
				}
				remaining -= len(part)
				if size := base64.RawStdEncoding.DecodedLen(len(part)); len(buf) < size {
					buf = make([]byte, size)
				}
				if n, err := base64.RawStdEncoding.Decode(buf, []byte(part)); err == nil {
					text := string(buf[:n])
					// Export also inspects BOM-marked UTF-16; keep all observations
					// when retention cannot inspect that representation.
					if strings.HasPrefix(text, "\xff\xfe") || strings.HasPrefix(text, "\xfe\xff") {
						return false
					}
					// Binary decodings are retained whole; only text is rescanned, as in export.
					if !utf8.ValidString(text) {
						retain(text)
					} else if !scan(text, depth+1) {
						return false
					}
					if !inflate.Scan(text, &remaining, depth+1, offset == 0 && len(part) == len(token) && !literalDigest && boundedinflate.SpeculativeBase64(part), scan) {
						return false
					}
				}
			}
			return true
		}
		for rest := value; rest != ""; {
			match := retainedBase64Run.FindStringIndex(rest)
			if match == nil {
				break
			}
			token := rest[match[0]:match[1]]
			rest = rest[match[1]:]
			if !scanToken(token) {
				return false
			}
			if strings.ContainsAny(token, " \t\r\n\f") {
				for part := range strings.FieldsSeq(token) {
					if !scanToken(part) {
						return false
					}
				}
			}
		}
		if strings.Contains(value, `\`) {
			if len(value) > remaining/4 {
				return false
			}
			remaining -= 4 * len(value)
			inString, escaped, hasEscape := false, false, false
			for i := range value {
				if !inString {
					if value[i] == '"' {
						inString, hasEscape = true, false
					}
				} else if escaped {
					escaped = false
				} else if value[i] == '\\' {
					escaped, hasEscape = true, true
				} else if value[i] == '"' {
					inString = false
				}
			}
			if inString && hasEscape {
				return false
			}
			for rest := value; rest != ""; {
				match := retainedQuotedString.FindStringIndex(rest)
				if match == nil {
					break
				}
				part := rest[match[0]:match[1]]
				rest = rest[match[1]:]
				if !strings.Contains(part, `\`) {
					continue
				}
				var decoded string
				if json.Unmarshal([]byte(part), &decoded) != nil || !scan(decoded, depth+1) {
					return false
				}
			}
		}
		if strings.ContainsAny(value, "%+") {
			if len(value) > remaining/20 {
				return false
			}
			remaining -= 20 * len(value)
			decoded, err := url.PathUnescape(value)
			if err != nil {
				return false
			}
			if decoded != value && !scan(decoded, depth+1) {
				return false
			}
			if strings.ContainsRune(value, '+') {
				decoded, err = url.QueryUnescape(value)
				if err != nil || decoded != value && !scan(decoded, depth+1) {
					return false
				}
			}
		}
		return true
	}
	complete := true
	for _, value := range values {
		if !scan(value, 0) {
			complete = false
			break
		}
	}
	if !complete {
		for value := range other.secrets {
			s.addSecret(value)
		}
		for value := range other.inheritedSecrets {
			s.addSecret(value)
		}
		for value := range other.digests {
			s.addDigest(value)
		}
		for value := range other.inheritedDigests {
			s.addDigest(value)
		}
		if other.digestOverflow || other.inheritedDigestOverflow {
			s.mu.Lock()
			if !s.digestOverflow {
				s.digestOverflow = true
				s.revision++
			}
			s.mu.Unlock()
		}
	}
	if len(values) != 0 && other.secretOverflow {
		s.mu.Lock()
		if !s.secretOverflow {
			s.secretOverflow = true
			s.revision++
		}
		s.mu.Unlock()
	}
}

func (s *Sensitive) addSecret(value string) {
	s.add(value, false)
}

func (s *Sensitive) addDigest(value string) {
	s.add(value, true)
}

func (s *Sensitive) add(value string, digest bool) {
	if value == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.capture != nil {
		s.capture.add(value, digest)
	}
	values, overflow, limit := &s.secrets, &s.secretOverflow, 256
	inherited := s.inheritedSecrets
	if digest {
		values, overflow, limit = &s.digests, &s.digestOverflow, 16384
		inherited = s.inheritedDigests
	}
	if _, exists := (*values)[value]; exists {
		return
	}
	if _, exists := inherited[value]; exists {
		return
	}
	if len(*values) >= limit || len(value) > 4096 {
		if !*overflow {
			*overflow = true
			s.revision++
			if s.capture != nil {
				s.capture.mu.Lock()
				captureOverflow := &s.capture.secretOverflow
				if digest {
					captureOverflow = &s.capture.inheritedDigestOverflow
				}
				if !*captureOverflow {
					*captureOverflow = true
					s.capture.revision++
				}
				s.capture.mu.Unlock()
			}
		}
		return
	}
	if *values == nil {
		*values = make(map[string]struct{})
	}
	(*values)[strings.Clone(value)] = struct{}{}
	s.revision++
}

func (s *Sensitive) ObserveHeader(header http.Header) {
	var decoded [32]byte
	for _, value := range header.Values("Stripe-Signature") {
		for part := range strings.SplitSeq(value, ",") {
			key, digest, ok := strings.Cut(strings.TrimSpace(part), "=")
			if ok && (key == "v1" || key == "v0") && len(digest) == 64 {
				if _, err := hex.Decode(decoded[:], []byte(digest)); err == nil {
					s.addDigest(strings.ToLower(digest))
				}
			}
		}
	}
}

func (s *Sensitive) Matches(value string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.matchesEncoded(value)
}

func (s *Sensitive) matchesEncoded(value string) bool {
	if s.matches(value) {
		return true
	}
	if strings.ContainsAny(value, "%+") {
		if decoded, err := url.QueryUnescape(value); err == nil && s.matches(decoded) {
			return true
		}
		if decoded, err := url.PathUnescape(value); err == nil && s.matches(decoded) {
			return true
		}
	}
	return false
}

// UnsafeRequestURI checks raw, URL-decoded and Base64-decoded URI components.
func (s *Sensitive) UnsafeRequestURI(uri string) bool {
	if len(uri) > 64<<10 {
		return true
	}
	if s != nil {
		s.mu.RLock()
		defer s.mu.RUnlock()
		if s.matchesEncoded(uri) {
			return true
		}
	}
	unsafe := func(value string) bool {
		return MatchesCredential(value) || s != nil && s.matches(value)
	}
	if MatchesCredential(uri) {
		return true
	}
	var scratch [256]byte
	buf := scratch[:0]
	component := func(value string) bool {
		if unsafe(value) {
			return true
		}
		for value != "" {
			run := retainedBase64Run.FindStringIndex(value)
			if run == nil {
				break
			}
			token := retainedBase64Alphabet.Replace(value[run[0]:run[1]])
			value = value[run[1]:]
			for offset := 0; offset < 4 && offset+2 <= len(token); offset++ {
				part := token[offset:]
				if len(part)%4 == 1 {
					part = part[:len(part)-1]
				}
				decoded, err := base64.RawStdEncoding.AppendDecode(buf[:0], []byte(part))
				buf = decoded
				if err == nil && unsafe(string(decoded)) {
					return true
				}
			}
		}
		return false
	}
	target, fragment, _ := strings.Cut(uri, "#")
	path, query, _ := strings.Cut(target, "?")
	decodedPath, err := url.PathUnescape(path)
	if err != nil || component(strings.TrimPrefix(decodedPath, "/")) {
		return true
	}
	for part := range strings.SplitSeq(path, "/") {
		decoded, err := url.PathUnescape(part)
		if err != nil || component(decoded) {
			return true
		}
	}
	for _, fields := range []string{query, fragment} {
		for field := range strings.FieldsFuncSeq(fields, func(r rune) bool { return r == '&' || r == ';' || r == '?' }) {
			decodedField, err := url.QueryUnescape(field)
			if err != nil || unsafe(decodedField) {
				return true
			}
			if strings.ContainsRune(field, '+') {
				literalField, _ := url.PathUnescape(field)
				if unsafe(literalField) {
					return true
				}
			}
			name, value, _ := strings.Cut(field, "=")
			for _, part := range []string{name, value} {
				decoded, err := url.PathUnescape(part)
				if err != nil || component(decoded) {
					return true
				}
				if strings.ContainsRune(part, '+') {
					form, _ := url.QueryUnescape(part)
					if component(form) {
						return true
					}
				}
			}
		}
	}
	return false
}

func (s *Sensitive) matches(value string) bool {
	if s.secretOverflow {
		return true
	}
	for secret := range s.secrets {
		if strings.Contains(value, secret) {
			return true
		}
	}
	for secret := range s.inheritedSecrets {
		if strings.Contains(value, secret) {
			return true
		}
	}
	if len(s.digests)+len(s.inheritedDigests) == 0 && !s.digestOverflow && !s.inheritedDigestOverflow {
		return false
	}
	return scanDigests(value, func(digest string) bool {
		if s.digestOverflow || s.inheritedDigestOverflow {
			return true
		}
		_, observed := s.digests[digest]
		_, inherited := s.inheritedDigests[digest]
		return observed || inherited
	})
}

func scanDigests(value string, match func(string) bool) bool {
	for i, run := 0, 0; i < len(value); i++ {
		c := value[i] | 32
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			run = 0
			continue
		}
		run++
		if run >= 64 && match(strings.ToLower(value[i+1-64:i+1])) {
			return true
		}
	}
	return false
}
