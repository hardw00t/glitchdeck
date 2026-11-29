package tape

import (
	"fmt"
	"strings"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"gopkg.in/yaml.v3"
)

// Check before typed decoding can discard nulls or print user-controlled YAML in errors.
func checkSigning(root *yaml.Node) error {
	type visit struct {
		node       *yaml.Node
		path       string
		dup, merge bool
	}
	seen := make(map[visit]bool)
	var walk func(visit) error
	walk = func(v visit) error {
		if seen[v] {
			return nil
		}
		seen[v] = true
		n := unaliasSigningNode(v.node)
		switch n.Kind {
		case yaml.SequenceNode:
			path := v.path
			if !v.merge {
				switch path {
				case "script", "rules", "config_changes", "config_changes[].rules", "assertions", "cassettes":
					path += "[]"
				default:
					path = "?"
				}
			}
			for _, item := range n.Content {
				if err := walk(visit{item, path, v.dup, v.merge}); err != nil {
					return err
				}
			}
		case yaml.MappingNode:
			if !v.merge && (v.path == "rules[].fault" || v.path == "config_changes[].rules[].fault") {
				v.dup = signingYAMLString(yamlField(n, "type")) == "dup-webhook"
			}
			foundSigning := false
			for i := 0; i < len(n.Content); i += 2 {
				key, value := n.Content[i], n.Content[i+1]
				if isYAMLMerge(key) {
					if err := walk(visit{value, v.path, v.dup, true}); err != nil {
						return err
					}
					continue
				}
				name := signingYAMLString(key)
				if name == "signing" {
					if v.path != "script[].http" && !(v.dup && (v.path == "rules[].fault.params" || v.path == "config_changes[].rules[].fault.params")) {
						return fmt.Errorf("signing: only allowed at script[].http.signing or dup-webhook fault.params.signing")
					}
					path := v.path + ".signing"
					if foundSigning {
						return fmt.Errorf("%s: duplicate field", path)
					}
					foundSigning = true
					if err := checkSigningFields(value, path); err != nil {
						return err
					}
					continue
				}
				path := "?"
				switch {
				case (v.path == "script[].http" || v.path == "script[].stream" || v.path == "cassettes[].response") && name == "headers",
					v.path == "assertions[]" && name == "json_eq":
					continue // These maps contain application data, not tape options.
				case v.path == "" && (name == "script" || name == "rules" || name == "config_changes" || name == "assertions" || name == "cassettes"):
					path = name
				case v.path == "script[]" && (name == "http" || name == "stream"),
					v.path == "cassettes[]" && name == "response",
					v.path == "config_changes[]" && name == "rules",
					(v.path == "rules[]" || v.path == "config_changes[].rules[]") && name == "fault",
					(v.path == "rules[].fault" || v.path == "config_changes[].rules[].fault") && name == "params":
					path = v.path + "." + name
				}
				if err := walk(visit{value, path, v.dup, false}); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return walk(visit{node: root})
}

func checkSigningFields(node *yaml.Node, path string) error {
	n := unaliasSigningNode(node)
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("%s: expected a mapping", path)
	}
	fields := make(map[string]any, 3)
	for i := 0; i < len(n.Content); i += 2 {
		key := signingYAMLString(n.Content[i])
		switch key {
		case "scheme", "secret_env", "mode":
			if _, ok := fields[key]; ok {
				return fmt.Errorf("%s.%s: duplicate field", path, key)
			}
		case "secret":
			return fmt.Errorf("%s.secret: inline secrets are not allowed", path)
		default:
			return fmt.Errorf("%s: unknown signing field", path)
		}
		value := unaliasSigningNode(n.Content[i+1])
		if value.Kind != yaml.ScalarNode || value.ShortTag() != "!!str" {
			return fmt.Errorf("%s.%s: expected a string", path, key)
		}
		fields[key] = value.Value
	}
	_, err := signing.Parse(fields, path)
	return err
}

func unaliasSigningNode(n *yaml.Node) *yaml.Node {
	if n != nil && n.Kind == yaml.AliasNode {
		return n.Alias
	}
	return n
}

func signingYAMLString(n *yaml.Node) string {
	n = unaliasSigningNode(n)
	if n == nil || n.Kind != yaml.ScalarNode {
		return ""
	}
	if n.ShortTag() == "!!binary" {
		var text string
		_ = n.Decode(&text)
		return text
	}
	return n.Value
}

func (h HTTP) validateSigning() error {
	if h.Signing == nil {
		return nil
	}
	if err := h.Signing.Validate("script[].http.signing"); err != nil {
		return err
	}
	for name, value := range h.Headers {
		if strings.EqualFold(name, "Connection") {
			for token := range strings.SplitSeq(value, ",") {
				if strings.EqualFold(strings.TrimSpace(token), "Stripe-Signature") {
					return fmt.Errorf("script[].http.headers: Connection cannot remove Stripe-Signature when signing is configured")
				}
			}
		}
	}
	return nil
}

func (t Tape) usesSigning() bool {
	for _, step := range t.Script {
		if step.HTTP != nil && step.HTTP.Signing != nil {
			return true
		}
	}
	return t.hasReplaySigning(false)
}

func (t Tape) HasFreshReplaySigning() bool {
	return t.hasReplaySigning(true)
}

func (t Tape) hasReplaySigning(freshOnly bool) bool {
	hasSigning := func(rules []fault.Rule) bool {
		for _, rule := range rules {
			if value, ok := rule.Fault.Params["signing"]; ok {
				fields, _ := value.(map[string]any)
				if !freshOnly || fields["mode"] != "preserve" {
					return true
				}
			}
		}
		return false
	}
	if hasSigning(t.Rules) {
		return true
	}
	for _, change := range t.ConfigChanges {
		if hasSigning(change.Rules) {
			return true
		}
	}
	return false
}
