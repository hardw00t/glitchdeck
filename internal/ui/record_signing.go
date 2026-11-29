package ui

import "strings"

func (r *recorder) replayDigest(digest string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.running {
		return
	}
	if len(r.replayDigests) == 64*maxEntries {
		r.replayDigestOverflow = true
		return
	}
	if r.replayDigests == nil {
		r.replayDigests = make(map[string]struct{})
	}
	r.replayDigests[digest] = struct{}{}
}

// Full signatures are handled by the export scanner; bare digests need an exact match.
func (r *recorder) hasBareReplayDigest(value string) bool {
	if len(r.replayDigests) == 0 {
		return false
	}
	run := 0
	for i := range len(value) {
		c := value[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			run = 0
			continue
		}
		run++
		if run >= 64 {
			start := i + 1 - 64
			if strings.HasSuffix(value[:start], "v1=") {
				continue
			}
			if _, exists := r.replayDigests[value[start:i+1]]; exists || r.replayDigestOverflow {
				return true
			}
		}
	}
	return false
}
