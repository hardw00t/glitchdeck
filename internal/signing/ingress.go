package signing

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"os"
	"runtime"
	"strings"
)

// IngressToken holds only the digest of the configured sender credential.
type IngressToken struct{ digest [sha256.Size]byte }

// LoadIngressToken resolves an explicitly selected environment variable.
func LoadIngressToken(name string) (*IngressToken, error) {
	invalid := errors.New("invalid ingress token environment setting")
	if !validSecretEnv(name) {
		return nil, invalid
	}
	value := os.Getenv(name)
	if value == "" {
		return nil, invalid
	}
	for i := range len(value) {
		if value[i] <= ' ' || value[i] >= 0x7f || value[i] == ',' {
			return nil, invalid
		}
	}
	return &IngressToken{digest: sha256.Sum256([]byte(value))}, nil
}

func (t *IngressToken) Matches(value string) bool {
	if t == nil || value == "" {
		return false
	}
	digest := sha256.Sum256([]byte(value))
	return subtle.ConstantTimeCompare(digest[:], t.digest[:]) == 1
}

// IsIngressTokenEnv compares environment names using the platform's case rules.
func IsIngressTokenEnv(configured, name string) bool {
	return configured == name || runtime.GOOS == "windows" && strings.EqualFold(configured, name)
}
