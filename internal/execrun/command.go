package execrun

import (
	"path/filepath"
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
	program := ""
	if len(command) != 0 {
		program = strings.ToLower(filepath.Base(command[0]))
	}
	next := ""
	for i := 1; i < len(out); i++ {
		arg := command[i]
		option := arg
		if (program == "curl" || program == "curl.exe") && len(option) > 2 && option[0] == '-' && option[1] != '-' {
			if i := strings.IndexAny(option[1:], "UbuHE"); i > 0 &&
				strings.Trim(option[1:1+i], "sSvLfkiINqg012346#") == "" {
				option = "-" + option[1+i:]
			}
		}
		redact := false
		// A possible certificate filename must not mask another credential option.
		if next == "cert" && !strings.Contains(arg, ":") {
			next = ""
		}
		if next != "" {
			redact = next == "value" || next == "cert" && strings.Contains(arg, ":") || next == "header" && headerSensitive(arg)
			next = ""
		} else {
			switch {
			case option == "-H" || option == "--header" || option == "--proxy-header":
				next = "header"
			case strings.HasPrefix(option, "-H"):
				redact = headerSensitive(strings.TrimPrefix(option[2:], "="))
			case strings.HasPrefix(option, "--header="):
				redact = headerSensitive(option[len("--header="):])
			case strings.HasPrefix(option, "--proxy-header="):
				redact = headerSensitive(option[len("--proxy-header="):])
			case option == "-E" || option == "--cert" || option == "--proxy-cert":
				next = "cert"
			case strings.HasPrefix(option, "-E"):
				redact = strings.Contains(strings.TrimPrefix(option[2:], "="), ":")
			case strings.HasPrefix(option, "--cert="):
				redact = strings.Contains(option[len("--cert="):], ":")
			case strings.HasPrefix(option, "--proxy-cert="):
				redact = strings.Contains(option[len("--proxy-cert="):], ":")
			default:
				for _, flag := range []string{"--user", "-u", "--proxy-user", "-U", "--cookie", "-b", "--oauth2-bearer", "--aws-sigv4", "--password", "--pass", "--proxy-pass", "--http-password", "--proxy-password", "--ftp-password", "--tlspassword", "--proxy-tlspassword"} {
					if flag == "-b" && (program == "wget" || program == "wget.exe") {
						continue
					}
					if option == flag {
						next = "value"
						break
					}
					if len(flag) == 2 && strings.HasPrefix(option, flag) || strings.HasPrefix(option, flag+"=") {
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
