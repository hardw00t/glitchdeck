package tape

import (
	"strconv"
	"strings"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/signing"
)

func ObserveConfiguredSigning(t Tape, registry *signing.Sensitive) {
	for _, step := range t.Script {
		if step.HTTP != nil && step.HTTP.Signing != nil && step.HTTP.Signing.Validate("signing") == nil {
			step.HTTP.Signing.ObserveSecret(registry)
		}
	}
	observe := func(rules []fault.Rule) {
		for _, rule := range rules {
			rule.Enabled = true
			if config, ok := rule.FreshSigning(); ok {
				config.ObserveSecret(registry)
			}
		}
	}
	observe(t.Rules)
	for _, change := range t.ConfigChanges {
		observe(change.Rules)
	}
}

func SensitiveLabel(registry *signing.Sensitive, value string) bool {
	return proxy.UnsafeFaultLabel(registry, value)
}

func SensitiveError(registry *signing.Sensitive, message string) bool {
	if SensitiveLabel(registry, message) {
		return true
	}
	for {
		i := strings.IndexByte(message, '"')
		if i < 0 {
			return false
		}
		message = message[i:]
		quoted, err := strconv.QuotedPrefix(message)
		if err != nil {
			message = message[1:]
			continue
		}
		label, _ := strconv.Unquote(quoted)
		if SensitiveLabel(registry, label) {
			return true
		}
		message = message[len(quoted):]
	}
}
