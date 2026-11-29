package signing

import (
	"encoding/hex"
	"net/http"
	"net/url"
	"strings"
	"sync"
)

// Sensitive holds exact credentials and digests only in memory for one proxy session.
type Sensitive struct {
	mu                             sync.RWMutex
	secrets, digests               map[string]struct{}
	secretOverflow, digestOverflow bool
}

func (s *Sensitive) Active() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.secrets) != 0 || len(s.digests) != 0 || s.secretOverflow || s.digestOverflow
}

func (s *Sensitive) add(values *map[string]struct{}, overflow *bool, value string, limit int) {
	if value == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := (*values)[value]; exists {
		return
	}
	if len(*values) >= limit || len(value) > 4096 {
		*overflow = true
		return
	}
	if *values == nil {
		*values = make(map[string]struct{})
	}
	(*values)[strings.Clone(value)] = struct{}{}
}

func (s *Sensitive) ObserveHeader(header http.Header) {
	var decoded [32]byte
	for _, value := range header.Values("Stripe-Signature") {
		for part := range strings.SplitSeq(value, ",") {
			key, digest, ok := strings.Cut(strings.TrimSpace(part), "=")
			if ok && (key == "v1" || key == "v0") && len(digest) == 64 {
				if _, err := hex.Decode(decoded[:], []byte(digest)); err == nil {
					s.add(&s.digests, &s.digestOverflow, strings.ToLower(digest), 16384)
				}
			}
		}
	}
}

func (s *Sensitive) Matches(value string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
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

func (s *Sensitive) matches(value string) bool {
	if s.secretOverflow {
		return true
	}
	for secret := range s.secrets {
		if strings.Contains(value, secret) {
			return true
		}
	}
	if len(s.digests) == 0 {
		return false
	}
	for i, run := 0, 0; i < len(value); i++ {
		c := value[i] | 32
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			run = 0
			continue
		}
		run++
		if run >= 64 {
			if s.digestOverflow {
				return true
			}
			if _, exists := s.digests[strings.ToLower(value[i+1-64:i+1])]; exists {
				return true
			}
		}
	}
	return false
}
