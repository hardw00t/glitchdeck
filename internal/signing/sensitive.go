package signing

import (
	"encoding/hex"
	"maps"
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
	capture                        *Sensitive
}

func (s *Sensitive) Active() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.secrets) != 0 || len(s.digests) != 0 || s.secretOverflow || s.digestOverflow
}

// StartCapture rotates the export guard without changing the telemetry history's guard.
func (s *Sensitive) StartCapture() *Sensitive {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.capture = &Sensitive{secrets: maps.Clone(s.secrets), secretOverflow: s.secretOverflow}
	return s.capture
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
	if digest {
		values, overflow, limit = &s.digests, &s.digestOverflow, 16384
	}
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
					s.addDigest(strings.ToLower(digest))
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
