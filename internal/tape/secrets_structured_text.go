package tape

import (
	"encoding/base64"
	"strconv"
	"strings"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

func checkStructuredTextCredentials(media, text, field string, budget *scanBudget) error {
	graphql := media == "application/graphql"
	if !graphql && media != "application/yaml" && media != "application/x-yaml" &&
		media != "text/yaml" && media != "text/x-yaml" && !strings.HasSuffix(media, "+yaml") {
		return nil
	}
	if len(text) > budget.remaining {
		return unsupportedBody(field)
	}
	budget.remaining -= len(text)
	var credential, complete bool
	if graphql {
		credential, complete = graphqlCredential(strings.TrimPrefix(text, "\ufeff"), budget)
	} else {
		credential, complete = yamlCredential(text, budget)
	}
	if !complete {
		return unsupportedBody(field)
	}
	if credential {
		return &ExportBlockedError{Kind: "credential_form", Field: field}
	}
	return nil
}

func graphqlCredential(text string, budget *scanBudget) (credential, complete bool) {
	const used, defaulted = 1, 2
	type scope struct {
		variables map[string]uint8
		spreads   []string
	}
	var operations []*scope
	fragments := make(map[string]*scope)
	var current *scope
	var fragmentHeader bool
	spread := false
	parens, braces := 0, 0
	note := func(name string, flag uint8) bool {
		if current == nil {
			return false
		}
		if current.variables == nil {
			current.variables = make(map[string]uint8)
		}
		current.variables[name] |= flag
		return current.variables[name] == used|defaulted
	}
	finish := func() (bool, bool) {
		if parens != 0 || braces != 0 || fragmentHeader || spread {
			return false, false
		}
		for _, operation := range operations {
			if len(operation.spreads) == 0 {
				continue
			}
			visiting := make(map[string]bool)
			visited := make(map[string]bool)
			var visit func(string) (bool, bool)
			visit = func(name string) (bool, bool) {
				fragment, ok := fragments[name]
				if !ok || visiting[name] {
					return false, false
				}
				if visited[name] {
					return false, true
				}
				cost := 1 + len(fragment.variables) + len(fragment.spreads)
				if cost > budget.remaining {
					return false, false
				}
				budget.remaining -= cost
				visiting[name] = true
				for variable, flags := range fragment.variables {
					if flags&used != 0 && operation.variables[variable]&defaulted != 0 {
						return true, true
					}
				}
				for _, child := range fragment.spreads {
					if found, ok := visit(child); found || !ok {
						return found, ok
					}
				}
				delete(visiting, name)
				visited[name] = true
				return false, true
			}
			for _, name := range operation.spreads {
				if found, ok := visit(name); found || !ok {
					return found, ok
				}
			}
		}
		return false, true
	}
	var previous, variableName, variableType string
	var name, value, reference bool
	for {
		text = strings.TrimLeft(text, " \t\r\n,\ufeff")
		if text == "" {
			return finish()
		}
		if text[0] == '#' {
			end := strings.IndexAny(text, "\r\n")
			if end < 0 {
				return finish()
			}
			text = text[end:]
			continue
		}
		token := text[:1]
		if text[0] == '"' {
			var ok bool
			text, ok = afterGraphQLString(text)
			if !ok {
				return false, false
			}
		} else {
			if strings.HasPrefix(text, "...") {
				token = text[:3]
			}
			if graphqlNameByte(text[0]) {
				end := 1
				for end < len(text) && (graphqlNameByte(text[end]) || text[end] >= '0' && text[end] <= '9') {
					end++
				}
				token = text[:end]
			}
			text = text[len(token):]
		}
		if braces == 0 && parens == 0 {
			switch {
			case fragmentHeader:
				if !graphqlNameByte(token[0]) || fragments[token] != nil {
					return false, false
				}
				fragmentHeader = false
				current = &scope{}
				fragments[token] = current
			case current == nil && token == "fragment":
				fragmentHeader = true
			case current == nil && (token == "query" || token == "mutation" || token == "subscription"):
				current = &scope{}
				operations = append(operations, current)
			case token == "{" && current == nil:
				current = &scope{}
				operations = append(operations, current)
			}
		}
		if spread {
			switch {
			case token == "on", token == "@", token == "{":
			case graphqlNameByte(token[0]):
				current.spreads = append(current.spreads, token)
			default:
				return false, false
			}
		}
		spread = token == "..."
		if spread && (current == nil || braces == 0) {
			return false, false
		}
		if value && token != "$" && token != "null" ||
			reference && graphqlNameByte(token[0]) && note(token, used) ||
			variableType != "" && token == "=" && (signing.SensitiveJSONMember(variableType, "") || note(variableType, defaulted)) {
			return true, true
		}
		switch token {
		case "{":
			braces++
		case "}":
			braces--
			if braces < 0 {
				return false, false
			}
			if braces == 0 && parens == 0 {
				current = nil
			}
		case "(":
			parens++
		case ")":
			parens--
			if parens < 0 {
				return false, false
			}
			variableType = ""
		case "$", "@":
			variableType = ""
		}
		if variableName != "" && token == ":" {
			variableType = variableName
		}
		reference = value && token == "$"
		value = name && token == ":"
		name = false
		variableName = ""
		if parens > 0 && graphqlNameByte(token[0]) {
			if previous == "$" {
				variableName = token
			} else {
				name = signing.SensitiveJSONMember(token, "")
			}
		}
		previous = token
	}
}

func graphqlNameByte(c byte) bool {
	return c == '_' || c|0x20 >= 'a' && c|0x20 <= 'z'
}

func afterGraphQLString(text string) (string, bool) {
	if body, ok := strings.CutPrefix(text, `"""`); ok {
		for {
			i := strings.Index(body, `"""`)
			if i < 0 {
				return "", false
			}
			if i == 0 || body[i-1] != '\\' {
				return body[i+3:], true
			}
			body = body[i+3:]
		}
	}
	for body := text[1:]; ; {
		i := strings.IndexAny(body, "\"\\\r\n")
		if i < 0 {
			return "", false
		}
		if body[i] == '"' {
			return body[i+1:], true
		}
		if body[i] != '\\' || i+1 == len(body) {
			return "", false
		}
		body = body[i+2:]
	}
}

type yamlScalar struct {
	text   string
	quoted bool
}

// Inspect source mapping keys without expanding aliases or constructing a YAML graph.
func yamlCredential(text string, budget *scanBudget) (credential, complete bool) {
	text = strings.ReplaceAll(strings.ReplaceAll(text, "\r\n", "\n"), "\r", "\n")
	var key yamlScalar
	var anchor, tag string
	var aliases map[string]yamlScalar
	original := text
	for text != "" {
		before := text
		token, rest, ok := nextYAMLScalar(text)
		if !ok || len(before)-len(rest) > budget.remaining {
			return false, false
		}
		budget.remaining -= len(before) - len(rest)
		text = rest
		switch {
		case token.text == "?" && !token.quoted:
			return false, false
		case token.text == ":" && !token.quoted:
			if signing.SensitiveJSONMember(key.text, "") {
				value, after, ok := nextYAMLScalar(strings.TrimLeft(text, " \t"))
				if !ok {
					return false, false
				}
				if value.text == "\n" {
					indent := yamlIndent(original, len(original)-len(before))
					next := after
					for next != "" {
						line, rest, _ := strings.Cut(next, "\n")
						trimmed := strings.TrimLeft(line, " \t")
						if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
							break
						}
						next = rest
					}
					line, _, _ := strings.Cut(next, "\n")
					value.text = ""
					trimmed := strings.TrimLeft(line, " \t")
					nextIndent := len(line) - len(trimmed)
					if trimmed != "" && (nextIndent > indent ||
						nextIndent == indent && yamlSequenceEntry(trimmed)) {
						value.text = "{"
					}
				}
				if value.text != "" && value.text != "\n" && value.text != "}" && value.text != "]" {
					var v any = value.text
					if !value.quoted {
						if value.text == "~" || strings.EqualFold(value.text, "null") {
							continue
						}
						if number, err := strconv.ParseFloat(value.text, 64); err == nil {
							v = number
						}
					}
					if signing.SensitiveJSONMember(key.text, v) {
						return true, true
					}
				}
			}
			key = yamlScalar{}
		case !token.quoted && strings.HasPrefix(token.text, "&"):
			anchor = token.text[1:]
		case !token.quoted && strings.HasPrefix(token.text, "!"):
			switch token.text {
			case "!!str", "!!binary", "!!int", "!!float", "!!bool", "!!null", "!!timestamp":
			default:
				return false, false
			}
			tag = token.text
		case !token.quoted && strings.HasPrefix(token.text, "*"):
			var found bool
			key, found = aliases[token.text[1:]]
			if !found {
				return false, false
			}
		case !token.quoted && strings.ContainsAny(token.text, "|>"):
			// Block scalar contents are values, not additional mapping keys.
			if token.text[0] != '|' && token.text[0] != '>' {
				key = token
				continue
			}
			text = skipYAMLBlock(rest, yamlIndent(original, len(original)-len(before)))
		default:
			key = token
			if tag == "!!binary" {
				decoded, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(key.text), ""))
				if err != nil {
					return false, false
				}
				key.text = string(decoded)
			}
			tag = ""
			if anchor != "" {
				if aliases == nil {
					aliases = make(map[string]yamlScalar)
				}
				aliases[anchor], anchor = key, ""
			}
		}
	}
	return false, true
}

func nextYAMLScalar(text string) (yamlScalar, string, bool) {
	text = strings.TrimLeft(text, " \t\r\ufeff")
	if text == "" {
		return yamlScalar{}, "", true
	}
	if text[0] == '#' {
		if i := strings.IndexByte(text, '\n'); i >= 0 {
			return yamlScalar{text: "\n"}, text[i+1:], true
		}
		return yamlScalar{}, "", true
	}
	if strings.ContainsRune("{}[],:\n", rune(text[0])) || yamlSequenceEntry(text) || strings.HasPrefix(text, "? ") {
		return yamlScalar{text: text[:1]}, text[1:], true
	}
	if text[0] == '"' || text[0] == '\'' {
		quote := text[0]
		for i := 1; i < len(text); i++ {
			if quote == '"' && text[i] == '\\' {
				i++
				continue
			}
			if text[i] != quote {
				continue
			}
			if quote == '\'' && i+1 < len(text) && text[i+1] == '\'' {
				i++
				continue
			}
			value := strings.ReplaceAll(text[1:i], "''", "'")
			if quote == '"' {
				var err error
				value, err = strconv.Unquote(text[:i+1])
				if err != nil {
					return yamlScalar{}, "", false
				}
			}
			return yamlScalar{text: value, quoted: true}, text[i+1:], true
		}
		return yamlScalar{}, "", false
	}
	end := 0
	for end < len(text) {
		c := text[end]
		if strings.ContainsRune("{}[],\r\n", rune(c)) ||
			c == ':' && (end+1 == len(text) || strings.ContainsRune(" \t\r\n{}[],", rune(text[end+1]))) ||
			c == '#' && (end == 0 || text[end-1] == ' ') ||
			(c == ' ' || c == '\t') && strings.ContainsRune("&*!", rune(text[0])) {
			break
		}
		end++
	}
	if end == 0 {
		end = 1
	}
	return yamlScalar{text: strings.TrimSpace(text[:end])}, text[end:], true
}

func yamlSequenceEntry(text string) bool {
	return text != "" && text[0] == '-' && (len(text) == 1 || strings.ContainsRune(" \t\n", rune(text[1])))
}

func yamlIndent(text string, offset int) int {
	start := strings.LastIndexByte(text[:offset], '\n') + 1
	line := text[start:]
	contentIndent := func(col int) int {
		return len(line) - len(strings.TrimLeft(line[col:], " \t"))
	}
	tokenCol := contentIndent(offset - start)
	col := contentIndent(0)
	for yamlSequenceEntry(line[col:]) {
		next := contentIndent(col + 1)
		if next >= tokenCol {
			break
		}
		col = next
	}
	return col
}

func skipYAMLBlock(rest string, indent int) string {
	_, rest, _ = strings.Cut(rest, "\n")
	for rest != "" {
		line, next, _ := strings.Cut(rest, "\n")
		if strings.TrimSpace(line) != "" && len(line)-len(strings.TrimLeft(line, " \t")) <= indent {
			return rest
		}
		rest = next
	}
	return rest
}
