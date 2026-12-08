package execrun

import (
	"strconv"
	"strings"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

// RedactCommand returns the report-safe form of command without modifying it.
func RedactCommand(command []string) []string {
	return reportCommand(command)
}

func powershellHostOperand(param string) bool {
	switch param {
	case "wd", "of", "if", "ep", "ea", "configurationfile":
		return true
	}
	for _, option := range [...]struct {
		name string
		min  int
	}{
		{"workingdirectory", 2}, {"configurationname", 6}, {"custompipename", 3},
		{"windowstyle", 1}, {"outputformat", 1}, {"inputformat", 3}, {"executionpolicy", 2},
		{"encodedarguments", 8}, {"settingsfile", 8},
	} {
		if len(param) >= option.min && strings.HasPrefix(option.name, param) {
			return true
		}
	}
	return false
}

func niceCommandIndex(args []string, start int) int {
	for i := start; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--":
			return i + 1
		case arg == "-" || !strings.HasPrefix(arg, "-"):
			return i
		case arg == "-n" || arg == "--adjustment":
			i++
			if i == len(args) {
				return -1
			}
			arg = args[i]
		case strings.HasPrefix(arg, "--adjustment="):
			arg = strings.TrimPrefix(arg, "--adjustment=")
		case strings.HasPrefix(arg, "-n"):
			arg = arg[2:]
		default:
			arg = arg[1:]
		}
		if _, err := strconv.Atoi(arg); err != nil {
			return -1
		}
	}
	return len(args)
}

func redisQuotedAuth(arg string) bool {
	arg = strings.Trim(arg, " \t\r\n\v\f")
	open := strings.IndexAny(arg, `"'`)
	if open < 0 {
		return strings.EqualFold(arg, "AUTH")
	}
	quote := arg[open]
	if open > len("AUTH") || len(arg) < open+2 || arg[len(arg)-1] != quote {
		return false
	}
	var decoded [len("AUTH")]byte
	n := copy(decoded[:], arg[:open])
	for i := open + 1; i < len(arg)-1; i++ {
		c := arg[i]
		if c == '\\' && quote == '"' {
			i++
			if i >= len(arg)-1 {
				return false
			}
			c = arg[i]
			if c == 'x' && i+2 < len(arg)-1 {
				if v, err := strconv.ParseUint(arg[i+1:i+3], 16, 8); err == nil {
					c = byte(v)
					i += 2
				}
			} else if strings.ContainsRune("nrtba", rune(c)) {
				return false
			}
		} else if c == quote {
			return false
		}
		if n == len(decoded) {
			return false
		}
		decoded[n] = c
		n++
	}
	return n == len(decoded) && strings.EqualFold(string(decoded[:]), "AUTH")
}

func redactRedisAuth(args, report []string, quoted bool) {
	if (len(args) == 2 || len(args) == 3) &&
		(strings.EqualFold(args[0], "AUTH") || quoted && redisQuotedAuth(args[0])) {
		report[len(args)-1] = "[redacted]"
	}
}

var clientOperandFlags = map[string][2]string{
	"wget":      {"--post-data", "--body-data"},
	"redis-cli": {"-a", "--pass"},
	"docker":    {"-p", "--password"},
	"http":      {"-a", "--auth"},
	"https":     {"-a", "--auth"},
	"sshpass":   {"-p", ""},
}

func clientCredentialOperand(arg string, flags [2]string) (separate, attached bool) {
	name, _, hasValue := strings.Cut(arg, "=")
	if name == flags[0] || flags[1] != "" && name == flags[1] {
		return !hasValue, hasValue
	}
	return false, len(flags[0]) == 2 && strings.HasPrefix(arg, flags[0])
}

func httpieAuthOperand(arg string) (separate, attached bool) {
	if strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") {
		// Only operand-free options can precede -a in a cluster.
		arg = strings.TrimLeft(arg[1:], "jfxhmbvSdcqFI")
		if operand, ok := strings.CutPrefix(arg, "a"); ok {
			return operand == "", operand != ""
		}
	}
	return false, false
}

func redactEnvAssignment(args, report []string, name string) {
	for i, arg := range args {
		if key, _, ok := strings.Cut(arg, "="); ok && key == name {
			report[i] = "[redacted]"
		}
	}
}

func sshpassCommandIndex(args, report []string, wrapper int) int {
	for i := wrapper + 1; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "--":
			return i + 1
		case arg == "-" || !strings.HasPrefix(arg, "-"):
			return i
		}
		short := strings.TrimLeft(arg[1:], "v")
		if suffix, ok := strings.CutPrefix(short, "e"); ok {
			name := suffix
			if name == "" {
				name = "SSHPASS"
			}
			redactEnvAssignment(args[:wrapper], report[:wrapper], name)
			if legacy := strings.TrimLeft(suffix, "ev"); legacy != "" && strings.ContainsRune("pdfP", rune(legacy[0])) {
				// Older sshpass treats the suffix as flags; newer versions accept an environment name.
				for j := i; j < len(report); j++ {
					report[j] = "[redacted]"
				}
				return len(args)
			}
		}
		separate, attached := clientCredentialOperand("-"+short, clientOperandFlags["sshpass"])
		switch {
		case separate:
			if i+1 < len(args) {
				i++
				report[i] = "[redacted]"
			}
		case attached:
			report[i] = "[redacted]"
		case short == "d" || short == "f" || short == "P":
			i++
		}
	}
	return len(args)
}

func redactClientOperands(program string, args, report []string) {
	flags, ok := clientOperandFlags[program]
	if !ok {
		return
	}
	if program == "docker" {
		for len(args) != 0 && strings.HasPrefix(args[0], "-") {
			name, _, attached := strings.Cut(args[0], "=")
			args, report = args[1:], report[1:]
			if name == "--" {
				break
			}
			switch {
			case name == "--config" || name == "--context" || name == "--host" || name == "--log-level" || name == "--tlscacert" || name == "--tlscert" || name == "--tlskey":
				if !attached && len(args) != 0 {
					args, report = args[1:], report[1:]
				}
			case strings.HasPrefix(name, "-") && !strings.HasPrefix(name, "--"):
				if j := strings.IndexAny(name[1:], "cHl"); j >= 0 && j+2 == len(name) && !attached && len(args) != 0 {
					args, report = args[1:], report[1:]
				}
			}
		}
		if len(args) == 0 || args[0] != "login" {
			return
		}
		args, report = args[1:], report[1:]
	}
	redisCluster, redisClusterCall := false, false
	quotedInput := false
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if redisClusterCall && !strings.HasPrefix(arg, "-") {
			first, end := i+1, i+1 // Skip the cluster node operand.
			for end < len(args) && !strings.HasPrefix(args[end], "-") {
				end++
			}
			redactRedisAuth(args[first:end], report[first:end], quotedInput)
			redisClusterCall = false
			i = end - 1
			continue
		}
		if arg == "--" && program != "wget" || program == "redis-cli" && !redisCluster && !strings.HasPrefix(arg, "-") {
			auth := i
			if arg == "--" {
				auth++
			}
			if program == "redis-cli" {
				redactRedisAuth(args[auth:], report[auth:], quotedInput)
			}
			break
		}
		name, _, attached := strings.Cut(arg, "=")
		separate, credentialAttached := clientCredentialOperand(arg, flags)
		if (program == "http" || program == "https") && !separate && !credentialAttached {
			separate, credentialAttached = httpieAuthOperand(arg)
		}
		if program == "wget" && len(name) > 2 && (strings.HasPrefix(flags[0], name) || strings.HasPrefix(flags[1], name)) ||
			program == "redis-cli" && name == "--cluster-from-pass" {
			separate, credentialAttached = !attached, attached
		}
		switch {
		case separate:
			if i+1 < len(args) {
				report[i+1] = "[redacted]"
				// An apparent Wget body flag may itself be another option's operand.
				if program != "wget" {
					i++
				}
			}
		case credentialAttached:
			report[i] = "[redacted]"
		case !attached:
			switch program {
			case "docker":
				if arg == "-u" || arg == "--username" {
					i++
				}
			case "redis-cli":
				switch arg {
				case "--quoted-input":
					quotedInput = true
				case "--cluster":
					redisCluster = true
					redisClusterCall = i+1 < len(args) && strings.EqualFold(args[i+1], "call")
					i++
				case "-h", "-p", "-t", "-s", "-u", "-r", "-i", "-n", "-d", "-D", "-X", "--user",
					"--sni", "--cacert", "--cacertdir", "--cert", "--key", "--tls-ciphers", "--tls-ciphersuites",
					"--lru-test", "--pattern", "--quoted-pattern", "--count", "--intrinsic-latency", "--rdb",
					"--functions-rdb", "--pipe-timeout", "--memkeys-samples", "--keystats-samples", "--cursor", "--top", "--eval",
					"--cluster-replicas", "--cluster-master-id", "--cluster-from", "--cluster-to", "--cluster-from-user",
					"--cluster-slots", "--cluster-timeout", "--cluster-pipeline", "--cluster-threshold",
					"--test_hint", "--test_hint_file", "--show-pushes":
					i++
				}
			}
		}
	}
}

func reportCommand(command []string) []string {
	out := append([]string(nil), command...)
	base := func(name string) string {
		return name[strings.LastIndexAny(name, `/\`)+1:]
	}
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
		return ok && (signing.SensitiveHeader(name) ||
			nameContains(name, "auth", "token", "key", "secret", "session", "signature"))
	}
	positionalHeader := func(value string) bool {
		name, _, ok := strings.Cut(value, ":")
		if !ok || name == "" {
			return false
		}
		for i := range len(name) {
			c := name[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
				strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0) {
				return false
			}
		}
		return headerSensitive(value)
	}
	programIndex, curlAfter := 0, 0
wrappers:
	for programIndex < len(command) {
		switch strings.TrimSuffix(strings.ToLower(base(command[programIndex])), ".exe") {
		case "sshpass":
			programIndex = sshpassCommandIndex(command, out, programIndex)
			curlAfter = programIndex
			continue
		case "nice":
			if next := niceCommandIndex(command, programIndex+1); next >= 0 {
				programIndex = next
				continue
			}
			for i := programIndex + 1; i < len(out); i++ {
				out[i] = "[redacted]"
			}
			programIndex = len(command)
			break wrappers
		case "env":
		default:
			break wrappers
		}
		programIndex++
		for programIndex < len(command) {
			arg := command[programIndex]
			short := strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--")
			flags := strings.TrimLeft(strings.TrimPrefix(arg, "-"), "i0v")
			if short && strings.HasPrefix(flags, "S") || arg == "--split-string" || strings.HasPrefix(arg, "--split-string=") {
				for i := programIndex; i < len(out); i++ {
					out[i] = "[redacted]"
				}
				programIndex = len(command)
				break
			}
			if arg == "--" {
				programIndex++
				break
			}
			if short && (flags == "u" || flags == "C" || flags == "a") || arg == "--unset" || arg == "--chdir" || arg == "--argv0" {
				programIndex += 2
				continue
			}
			if strings.HasPrefix(arg, "-") || strings.Contains(arg, "=") {
				programIndex++
				continue
			}
			break
		}
		for programIndex < len(command) && strings.Contains(command[programIndex], "=") {
			programIndex++
		}
	}
	program := ""
	if programIndex < len(command) {
		program = strings.ToLower(base(command[programIndex]))
	}
	shellName := strings.TrimSuffix(program, ".exe")
	if shellName == "busybox" && programIndex+1 < len(command) && strings.EqualFold(command[programIndex+1], "wget") {
		redactClientOperands("wget", command[programIndex+2:], out[programIndex+2:])
	} else if programIndex < len(command) {
		redactClientOperands(shellName, command[programIndex+1:], out[programIndex+1:])
	}
	if shellName == "timeout" || shellName == "gtimeout" ||
		shellName == "busybox" && programIndex+1 < len(command) && command[programIndex+1] == "timeout" {
		for i := programIndex + 1; i < len(out); i++ {
			out[i] = "[redacted]"
		}
	}
	curlProgram := program == "curl" || program == "curl.exe"
	if shellName == "busybox" && programIndex+1 < len(command) {
		applet := strings.ToLower(command[programIndex+1])
		if applet == "sh" || applet == "ash" {
			shellName = applet
			programIndex++
		}
	}
	shell := shellName == "sh" || shellName == "bash" || shellName == "dash" || shellName == "zsh" || shellName == "ksh" || shellName == "ksh93" || shellName == "ash"
	shellCommand := -1
	if shell {
		commandMode := false
		for i := programIndex + 1; i < len(command); i++ {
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
			if !strings.HasPrefix(arg, "--") {
				flags := arg[1:]
				if pos := strings.IndexByte(flags, 'c'); arg[0] == '-' && pos >= 0 {
					commandMode = true
					if tail := flags[pos+1:]; tail != "" && tail != "o" && tail != "O" {
						shellCommand = i
						break
					}
				}
				if pos := strings.IndexAny(flags, "oO"); pos >= 0 {
					if pos != len(flags)-1 {
						for j := i + 1; j < len(out); j++ {
							out[j] = "[redacted]"
						}
						break
					}
					i++
				}
			} else if arg == "--rcfile" || arg == "--init-file" || shellName == "zsh" && arg == "--emulate" {
				i++
			}
		}
	}
	if shellName == "powershell" || shellName == "pwsh" || shellName == "cmd" {
		for i := programIndex + 1; i < len(command); i++ {
			arg := strings.ToLower(command[i])
			if shellName == "cmd" {
				if strings.HasPrefix(arg, "/c") || strings.HasPrefix(arg, "/k") {
					start := i + 1
					if len(arg) > 2 {
						start = i
					}
					for j := start; j < len(out); j++ {
						out[j] = "[redacted]"
					}
					break
				}
				continue
			}
			if len(arg) < 2 || arg[0] != '-' && !(shellName == "powershell" && arg[0] == '/') {
				continue
			}
			param := strings.TrimPrefix(arg[1:], "-")
			if param == "" {
				continue
			}
			if powershellHostOperand(param) {
				i++
				continue
			}
			if strings.HasPrefix("file", param) {
				break
			}
			if param == "cwa" || param == "ec" || strings.HasPrefix("commandwithargs", param) ||
				strings.HasPrefix("encodedcommand", param) {
				for j := i + 1; j < len(out); j++ {
					out[j] = "[redacted]"
				}
				break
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
	if len(command) != 0 {
		if name, _, ok := strings.Cut(command[0], "="); ok && signing.SensitiveEnvName(name) {
			out[0] = "[redacted]"
		}
	}
	next := ""
	uncertainCurl := false
	for i := 1; i < len(out); i++ {
		arg := command[i]
		curl := curlProgram && i >= curlAfter
		if shellCommand >= 0 && i >= shellCommand {
			out[i] = "[redacted]"
			continue
		}
		if shellName == "kubectl" && i > programIndex {
			name, _, attached := strings.Cut(arg, "=")
			switch name {
			case "--token", "--docker-password", "--from-literal":
				if attached {
					out[i] = "[redacted]"
				} else if i+1 < len(out) {
					out[i+1] = "[redacted]"
				}
			}
		}
		option := arg
		if curl && len(option) > 2 && option[0] == '-' && option[1] != '-' {
			// A short option that takes a value ends the cluster; any suffix is its operand.
			flags := strings.TrimLeft(option[1:], "aBfgGIijkJlLMnNOpsSRvVZq012346#:")
			if flags != "" && len(flags) != len(option)-1 {
				option = "-" + flags
			}
		}
		if curl && strings.HasPrefix(option, "--expand-") && (next == "" || uncertainCurl) {
			option = "--" + strings.TrimPrefix(option, "--expand-")
			if option == "--x" || strings.HasPrefix(option, "--x=") {
				option = "-" + option[2:]
			}
			name, operand, attached := strings.Cut(option, "=")
			index := i
			if !attached && i+1 < len(command) {
				index, operand = i+1, command[i+1]
			}
			switch name {
			case "--proxy", "--proxy1.0", "-x", "--preproxy", "--socks4", "--socks4a", "--socks5", "--socks5-hostname":
				if strings.Contains(operand, "{{") || strings.Contains(operand, "@") {
					out[index] = "[redacted]"
				}
			case "--header", "--proxy-header":
				headerName, _, _ := strings.Cut(operand, ":")
				if strings.Contains(headerName, "{{") {
					out[index] = "[redacted]"
				}
			}
		}
		if curl {
			variableAssignment := func(value string) bool {
				eq := strings.IndexByte(value, '=')
				at := strings.IndexByte(value, '@')
				return eq >= 0 && (at < 0 || eq < at)
			}
			optionName, value, attached := strings.Cut(option, "=")
			variable := optionName == "--variable"
			if variable && !attached && i+1 < len(out) && variableAssignment(command[i+1]) {
				out[i+1] = "[redacted]"
			} else if variable && attached && variableAssignment(value) {
				out[i] = "[redacted]"
			}
			name, _, attached := strings.Cut(option, "=")
			body := strings.HasPrefix(name, "-d") || strings.HasPrefix(name, "-F")
			if body {
				attached = attached || len(name) > 2
			} else if long, ok := strings.CutPrefix(name, "--"); ok {
				switch long {
				case "data", "data-ascii", "data-raw", "data-binary", "data-urlencode", "json", "form", "form-string", "url-query":
					body = true
				}
			}
			if body {
				if attached {
					out[i] = "[redacted]"
				} else if i+1 < len(out) {
					out[i+1] = "[redacted]"
				}
			}
		}
		if curl && (option == "-w" || option == "--write-out") {
			// Screen a header-looking format operand under both interpretations.
			uncertainCurl = true
		}
		proxyShort := curl && strings.HasPrefix(option, "-x")
		proxyName, _, proxyHasValue := strings.Cut(option, "=")
		proxyLong := proxyName == "--proxy" || curl && (proxyName == "--proxy1.0" || proxyName == "--preproxy" || proxyName == "--socks4" || proxyName == "--socks4a" || proxyName == "--socks5" || proxyName == "--socks5-hostname")
		proxyAttached := proxyLong && proxyHasValue || proxyShort && option != "-x"
		redact := proxyAttached && strings.Contains(option, "@")
		separate, attached := credentialOption(option)
		// Unknown curl options can take operands. An ambiguous parse must not reveal credentials.
		if curl && separate && i+1 < len(out) {
			out[i+1] = "[redacted]"
		}
		proxySeparate := proxyLong && !proxyHasValue || proxyShort && option == "-x"
		if proxySeparate && i+1 < len(out) && strings.Contains(command[i+1], "@") {
			out[i+1] = "[redacted]"
		}
		pending := next
		next = ""
		redact = redact || pending == "value" || pending == "cert" && strings.Contains(arg, ":") ||
			pending == "header" && headerSensitive(arg) ||
			(shellName == "http" || shellName == "https") && i > programIndex && positionalHeader(arg) || pending != "" && curl && attached
		// An unknown curl option may have consumed an option-looking token.
		// Screen both interpretations of later flags.
		if pending == "" || uncertainCurl {
			switch {
			case curl && (proxySeparate || option == "--user-agent" || option == "--referer" || option == "--output" ||
				option == "-w" || option == "--write-out"):
				next = "plain"
			case option == "-H" || option == "--header" || option == "--proxy-header":
				next = "header"
			case strings.HasPrefix(option, "-H"):
				redact = redact || headerSensitive(strings.TrimPrefix(option[2:], "="))
			case strings.HasPrefix(option, "--header="):
				redact = redact || headerSensitive(option[len("--header="):])
			case strings.HasPrefix(option, "--proxy-header="):
				redact = redact || headerSensitive(option[len("--proxy-header="):])
			case option == "-E" || option == "--cert" || option == "--proxy-cert":
				next = "cert"
			case strings.HasPrefix(option, "-E"):
				redact = redact || strings.Contains(strings.TrimPrefix(option[2:], "="), ":")
			case strings.HasPrefix(option, "--cert="):
				redact = redact || strings.Contains(option[len("--cert="):], ":")
			case strings.HasPrefix(option, "--proxy-cert="):
				redact = redact || strings.Contains(option[len("--proxy-cert="):], ":")
			default:
				if separate {
					next = "value"
				} else if curl && len(option) == 2 && option[0] == '-' &&
					strings.ContainsRune("ACcDdeFhmKoPQrtTXYyz", rune(option[1])) {
					next = "plain"
				} else if curl && strings.HasPrefix(option, "--") && len(option) > 2 && !strings.ContainsRune(option, '=') {
					uncertainCurl = true
				}
				redact = redact || attached
			}
		}
		if name, _, ok := strings.Cut(arg, "="); ok && !strings.ContainsAny(name, " /?:#\t\r\n") &&
			(signing.SensitiveEnvName(name) || nameContains(name, "token", "key", "secret", "password", "auth")) {
			redact = true
		}
		if signing.RedactURL(arg) != arg || signing.MatchesCredential(arg) {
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
