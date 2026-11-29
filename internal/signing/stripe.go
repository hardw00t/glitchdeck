package signing

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

const MissingSecret = "signing_secret_missing"

const HTTP2DebugRefusal = "signing_http2_debug_enabled"

var ErrHTTP2Debug = errors.New(HTTP2DebugRefusal)

// Go's HTTP/2 debug flags are latched during package initialization.
var http2DebugAtStartup = http2Debug(os.Getenv("GODEBUG"))

func http2Debug(value string) bool {
	return strings.Contains(value, "http2debug=1") || strings.Contains(value, "http2debug=2")
}

func HTTP2DebugEnabled() bool {
	return http2DebugAtStartup || http2Debug(os.Getenv("GODEBUG"))
}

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
	sensitive.addDigest(signed[len(signed)-2*sha256.Size:])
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
	sensitive.addSecret(secret)
	return secret
}
