package signing

import "strings"

// GraphQLCredential reports credentials and whether the document was fully screened.
func GraphQLCredential(text string, budget *int) (credential, complete bool) {
	return graphQLCredential(text, budget, nil)
}

func graphQLCredential(text string, budget *int, supplied map[string]bool) (credential, complete bool) {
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
			for variable, flags := range operation.variables {
				if flags&used != 0 && supplied[variable] {
					return true, true
				}
			}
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
				if cost > *budget {
					*budget = -1
					return false, false
				}
				*budget -= cost
				visiting[name] = true
				for variable, flags := range fragment.variables {
					if flags&used != 0 && (operation.variables[variable]&defaulted != 0 || supplied[variable]) {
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
			variableType != "" && token == "=" && (SensitiveJSONMember(variableType, "") || note(variableType, defaulted)) {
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
				name = SensitiveJSONMember(token, "")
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
