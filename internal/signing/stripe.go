package signing

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"os"
	"strconv"
	"time"
)

const MissingSecret = "signing_secret_missing"

// Apply signs the bytes about to be sent. A false result means no request may be sent.
func (c Config) Apply(header http.Header, body []byte, sensitive *Sensitive) bool {
	if c.Mode == "preserve" {
		return true
	}
	secret := c.observeSecret(sensitive)
	if secret == "" {
		return false
	}
	var buf [96]byte
	value := strconv.AppendInt(append(buf[:0], "t="...), time.Now().Unix(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write(append(value[2:], '.'))
	_, _ = mac.Write(body)
	var digest [sha256.Size]byte
	value = hex.AppendEncode(append(value, ",v1="...), mac.Sum(digest[:0]))
	signed := string(value)
	header.Set("Stripe-Signature", signed)
	sensitive.add(&sensitive.digests, &sensitive.digestOverflow, signed[len(signed)-2*sha256.Size:], 16384)
	return true
}

// ObserveSecret registers the key before publishing the untouched original.
func (c Config) ObserveSecret(sensitive *Sensitive) {
	if c.Mode != "preserve" {
		c.observeSecret(sensitive)
	}
}

func (c Config) observeSecret(sensitive *Sensitive) string {
	secret := os.Getenv(c.SecretEnv)
	sensitive.add(&sensitive.secrets, &sensitive.secretOverflow, secret, 256)
	return secret
}
