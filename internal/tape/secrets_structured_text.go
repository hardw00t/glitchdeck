package tape

import (
	"encoding/base64"
	"encoding/csv"
	"io"
	"strconv"
	"strings"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

func checkStructuredTextCredentials(media, text, field string, budget *scanBudget) error {
	graphql := media == "application/graphql"
	if !graphql && media != "text/csv" && media != "application/yaml" && media != "application/x-yaml" &&
		media != "text/yaml" && media != "text/x-yaml" && !strings.HasSuffix(media, "+yaml") {
		return nil
	}
	if media == "text/csv" && budget.partialBody {
		return unsupportedBody(field)
	}
	if len(text) > budget.remaining {
		return unsupportedBody(field)
	}
	budget.remaining -= len(text)
	var credential, complete bool
	switch {
	case graphql:
		credential, complete = signing.GraphQLCredential(strings.TrimPrefix(text, "\ufeff"), &budget.remaining)
	case media == "text/csv":
		credential, complete = csvCredential(text)
	default:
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

func csvCredential(text string) (credential, complete bool) {
	text = strings.TrimPrefix(text, "\ufeff")
	start := strings.TrimLeft(text, " \t\r\n")
	// shortcut: withhold Excel delimiter directives, add dialect support only if needed.
	if len(start) >= 4 && strings.EqualFold(start[:4], "sep=") || csvHasLoneCR(text) {
		return false, false
	}
	var r *csv.Reader
	var columns []int
	dialects, named := 0, false
	for _, delimiter := range [...]rune{',', ';', '\t'} {
		candidate := csv.NewReader(strings.NewReader(text))
		candidate.Comma, candidate.ReuseRecord = delimiter, true
		header, err := candidate.Read()
		if err == io.EOF {
			return false, true
		}
		if err != nil {
			continue
		}
		if len(header) > 1 {
			dialects++
		}
		selected := r == nil || len(header) > 1 && dialects == 1
		if selected {
			r, columns = candidate, columns[:0]
		}
		for i, name := range header {
			if signing.SensitiveQueryName(strings.TrimSpace(name)) || signing.SensitiveHeader(name) {
				named = true
				if selected {
					columns = append(columns, i)
				}
			}
		}
	}
	if r == nil || dialects > 1 && named {
		return false, false
	}
	for {
		row, err := r.Read()
		if err != nil {
			return false, err == io.EOF
		}
		for _, i := range columns {
			if row[i] != "" {
				return true, true
			}
		}
	}
}

func csvHasLoneCR(text string) bool {
	if !strings.ContainsRune(text, '\r') {
		return false
	}
	// The CSV reader validates quote placement; doubled quotes leave parity unchanged.
	quoted := false
	for i := range len(text) {
		switch text[i] {
		case '"':
			quoted = !quoted
		case '\r':
			if !quoted && (i+1 == len(text) || text[i+1] != '\n') {
				return true
			}
		}
	}
	return false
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
