package execrun

import (
	"strings"

	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/ui"
)

func reportCommand(command []string) []string {
	out := append([]string(nil), command...)
	nameContains := func(name string, words ...string) bool {
		name = strings.ToLower(name)
		for _, word := range words {
			if strings.Contains(name, word) {
				return true
			}
		}
		return false
	}
	headerSensitive := func(value string) bool {
		name, _, ok := strings.Cut(value, ":")
		name = strings.TrimSpace(name)
		return ok && (strings.EqualFold(name, "Cookie") || strings.EqualFold(name, "Set-Cookie") ||
			nameContains(name, "auth", "token", "key", "secret", "session", "signature"))
	}
	next := ""
	for i := 1; i < len(out); i++ {
		arg := command[i]
		redact := false
		if next != "" {
			redact = next == "value" || headerSensitive(arg)
			next = ""
		} else {
			switch {
			case arg == "-H" || arg == "--header":
				next = "header"
			case strings.HasPrefix(arg, "-H"):
				redact = headerSensitive(strings.TrimPrefix(arg[2:], "="))
			case strings.HasPrefix(arg, "--header="):
				redact = headerSensitive(arg[len("--header="):])
			default:
				for _, flag := range []string{"--user", "-u", "--oauth2-bearer", "--password"} {
					if arg == flag {
						next = "value"
						break
					}
					if flag == "-u" && strings.HasPrefix(arg, flag) || strings.HasPrefix(arg, flag+"=") {
						redact = true
						break
					}
				}
			}
		}
		if name, _, ok := strings.Cut(arg, "="); ok && !strings.ContainsAny(name, " /?:#\t\r\n") &&
			nameContains(name, "token", "key", "secret", "password", "auth") {
			redact = true
		}
		if ui.RedactQuery(arg) != arg || signing.MatchesCredential(arg) {
			redact = true
		}
		var authority string
		if _, rest, ok := strings.Cut(arg, "://"); ok {
			authority = rest
		} else if rest, ok := strings.CutPrefix(arg, "//"); ok {
			authority = rest
		}
		if end := strings.IndexAny(authority, "/?#"); end >= 0 {
			authority = authority[:end]
		}
		if strings.ContainsRune(authority, '@') {
			redact = true
		}
		if redact {
			out[i] = "[redacted]"
		}
	}
	return out
}
