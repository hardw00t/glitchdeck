package execrun

import (
	"path/filepath"
	"strings"

	"github.com/hardw00t/glitchdeck/internal/signing"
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
	curl := program == "curl" || program == "curl.exe"
	shell := program == "sh" || program == "bash"
	shellCommand := -1
	if shell {
		commandMode := false
		for i := 1; i < len(command); i++ {
			arg := command[i]
			if arg == "--" {
				if commandMode {
					shellCommand = i + 1
				}
				break
			}
			if len(arg) < 2 || !strings.ContainsRune("-+", rune(arg[0])) {
				if commandMode {
					shellCommand = i
				}
				break
			}
			if arg[0] == '-' && !strings.HasPrefix(arg, "--") && strings.Contains(arg[1:], "c") {
				commandMode = true
			}
			switch arg {
			case "-o", "-O", "+o", "+O", "--rcfile", "--init-file":
				i++
			}
		}
	}
	credentialOption := func(option string) (separate, attached bool) {
		for _, flag := range []string{"--user", "-u", "--proxy-user", "-U", "--cookie", "-b", "--oauth2-bearer", "--aws-sigv4", "--password", "--pass", "--proxy-pass", "--http-password", "--proxy-password", "--ftp-password", "--tlspassword", "--proxy-tlspassword"} {
			if flag == "-b" && (program == "wget" || program == "wget.exe") {
				continue
			}
			if option == flag {
				return true, false
			}
			if len(flag) == 2 && strings.HasPrefix(option, flag) || strings.HasPrefix(option, flag+"=") {
				return false, true
			}
		}
		return false, false
	}
	next := ""
	for i := 1; i < len(out); i++ {
		arg := command[i]
		if i == shellCommand {
			// Shell syntax cannot be safely split into arguments without interpreting it.
			out[i] = "[redacted]"
			continue
		}
		option := arg
		if curl && len(option) > 2 && option[0] == '-' && option[1] != '-' {
			if i := strings.IndexAny(option[1:], "UbuHEx"); i > 0 &&
				strings.Trim(option[1:1+i], "aBfGIijkJlLnNOpsSQRvZqg012346#") == "" {
				option = "-" + option[1+i:]
			}
		}
		proxyShort := curl && strings.HasPrefix(option, "-x")
		proxyAttached := next == "" && (strings.HasPrefix(option, "--proxy=") || proxyShort && option != "-x")
		redact := proxyAttached && strings.Contains(option, "@")
		separate, attached := credentialOption(option)
		// Unknown curl options can take operands. An ambiguous parse must not reveal credentials.
		if curl && separate && i+1 < len(out) {
			out[i+1] = "[redacted]"
		}
		if next == "" && (option == "--proxy" || proxyShort && option == "-x") && i+1 < len(out) && strings.Contains(command[i+1], "@") {
			out[i+1] = "[redacted]"
		}
		if next != "" {
			redact = redact || curl && attached || next == "value" || next == "cert" && strings.Contains(arg, ":") || next == "header" && headerSensitive(arg)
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
				if separate {
					next = "value"
				}
				redact = redact || attached
			}
		}
		if name, _, ok := strings.Cut(arg, "="); ok && !strings.ContainsAny(name, " /?:#\t\r\n") &&
			nameContains(name, "token", "key", "secret", "password", "auth") {
			redact = true
		}
		if signing.RedactQuery(arg) != arg || signing.MatchesCredential(arg) {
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
