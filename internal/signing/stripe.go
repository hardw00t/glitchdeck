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
func (c Config) Apply(header http.Header, body []byte) bool {
	if c.Mode == "preserve" {
		return true
	}
	secret := os.Getenv(c.SecretEnv)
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
	header.Set("Stripe-Signature", string(value))
	return true
}
