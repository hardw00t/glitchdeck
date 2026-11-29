package proxy

import (
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/signing"
)

func (p *Proxy) skipUnsupportedSSE(gen uint64, rule *fault.Rule, encoding, rawEncoding string) string {
	reason, warn := p.deferUnsupportedSSE(gen, rule, encoding, rawEncoding)
	warn(false)
	return reason
}

func safeBodyPreview(sensitive *signing.Sensitive, preview string, form bool) bool {
	return safeMediaBodyPreview(sensitive, preview, form, false, false, false)
}

func TestLateSSEEncodingScreensOriginalValue(t *testing.T) {
	const env = "GD_FIX2_SSE_KEY"
	raw := strings.Repeat("Qr", 12) + strings.Repeat("x", 12)
	t.Setenv(env, raw)
	p := New(nil, fault.Config{}, nil)
	defer p.Close()
	p.SetOptions(Options{SuppressStderr: true})
	rule := &fault.Rule{ID: "sse"}
	normalized := strings.ToLower(raw)
	p.skipUnsupportedSSE(0, rule, normalized, normalized)
	p.skipUnsupportedSSE(0, rule, normalized, raw)
	if p.Stats()[rule.ID].SkipReasons["encoding_unsupported:"+normalized] != 2 {
		t.Fatal("unsigned encoding category changed before registration")
	}
	(signing.Config{SecretEnv: env}).ObserveSecret(p.SigningSensitive())
	reasons := p.Stats()[rule.ID].SkipReasons
	if len(reasons) != 1 || reasons["encoding_unsupported"] != 2 {
		t.Fatal("late registration did not fold the original encoding category")
	}
}
