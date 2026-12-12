package tape

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"gopkg.in/yaml.v3"
)

// Check before typed decoding can discard nulls or print user-controlled YAML in errors.
func checkSigning(root *yaml.Node) error {
	type visit struct {
		node       *yaml.Node
		path       string
		owner      *yaml.Node
		shadowed   bool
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
				next := v
				next.node, next.path = item, path
				if err := walk(next); err != nil {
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
					next := v
					next.node, next.merge = value, true
					if next.owner == nil {
						next.owner = n
					}
					if err := walk(next); err != nil {
						return err
					}
					continue
				}
				name := signingYAMLString(key)
				shadowed := v.shadowed || v.owner != nil && v.path != "?" && yamlField(v.owner, name) != value
				if name == "signing" {
					if v.path != "script[].http" && !(v.dup && (v.path == "rules[].fault.params" || v.path == "config_changes[].rules[].fault.params")) {
						return fmt.Errorf("signing: only allowed at script[].http.signing or dup-webhook fault.params.signing")
					}
					path := v.path + ".signing"
					if shadowed {
						return fmt.Errorf("%s: signing cannot be shadowed by a YAML merge", path)
					}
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
				if err := walk(visit{node: value, path: path, dup: v.dup, shadowed: shadowed}); err != nil {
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
	connectionUpgrade, websocketUpgrade := false, false
	for name, value := range h.Headers {
		if strings.EqualFold(name, "Connection") {
			for token := range strings.SplitSeq(value, ",") {
				if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
					connectionUpgrade = true
				}
				if strings.EqualFold(strings.TrimSpace(token), "Stripe-Signature") {
					return fmt.Errorf("script[].http.headers: Connection cannot remove Stripe-Signature when signing is configured")
				}
			}
		}
		if strings.EqualFold(name, "Upgrade") && strings.EqualFold(strings.TrimSpace(value), "websocket") {
			websocketUpgrade = true
		}
	}
	if (h.Method == "" || h.Method == "GET") && h.Body != "" && connectionUpgrade && websocketUpgrade {
		return fmt.Errorf("script[].http: signed WebSocket upgrade cannot have a body")
	}
	return nil
}

func missingStepSigning(name string, config *signing.Config) []Result {
	message := signing.MissingSecret + ": [invalid environment variable]"
	if config != nil && config.Validate("signing") == nil {
		message = signing.MissingSecret + ": " + config.SecretEnv
	}
	return []Result{{Name: name, Failures: []string{message}}}
}

type stepRoundTripper func(*http.Request) (*http.Response, error)

func (f stepRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func screenReportFaults(report *RunReport, sensitive *signing.Sensitive) {
	faults := report.AppliedFaults
	for i := range faults {
		if sensitive.Matches(faults[i].RuleID) {
			faults[i].RuleID = "REDACTED"
		}
		screenReplayEnvs(faults[i].Replays, sensitive)
	}
	var hiddenIDs []string
	for id, stats := range report.Rules {
		screenReplayEnvs(stats.Replays, sensitive)
		if sensitive.Matches(id) {
			hiddenIDs = append(hiddenIDs, id)
		}
	}
	slices.Sort(hiddenIDs)
	next := 1
	for _, id := range hiddenIDs {
		stats := report.Rules[id]
		delete(report.Rules, id)
		for {
			label := "REDACTED"
			if next > 1 {
				label += "-" + strconv.Itoa(next)
			}
			next++
			if _, exists := report.Rules[label]; !exists {
				report.Rules[label] = stats
				break
			}
		}
	}
}

func screenReplayEnvs(stats *proxy.ReplayStats, sensitive *signing.Sensitive) {
	if stats == nil {
		return
	}
	// Replay modes, outcomes and status categories are generated by the proxy.
	var redacted uint64
	for name, count := range stats.MissingSigningEnv {
		if sensitive.Matches(name) {
			delete(stats.MissingSigningEnv, name)
			redacted += count
		}
	}
	if redacted != 0 {
		stats.MissingSigningEnv["REDACTED"] += redacted
	}
	for _, mode := range stats.ByMode {
		screenReplayEnvs(mode, sensitive)
	}
}

func (t Tape) HasSigning() bool {
	for _, step := range t.Script {
		if step.HTTP != nil && step.HTTP.Signing != nil {
			return true
		}
	}
	return hasSigningRules(t.Rules) || slices.ContainsFunc(t.ConfigChanges, func(c ConfigChange) bool {
		return hasSigningRules(c.Rules)
	})
}

// CheckSigningDebug rejects HTTP/2 debug logging before proxy traffic can run.
func (t Tape) CheckSigningDebug() error {
	return fault.CheckProxyDebug()
}

func hasSigningRules(rules []fault.Rule) bool {
	for _, rule := range rules {
		if _, ok := rule.Fault.Params["signing"]; ok {
			return true
		}
	}
	return false
}

// WithSigningProtection keeps the capture's export guard out of the tape format.
func (t Tape) WithSigningProtection(sensitive *signing.Sensitive) Tape {
	t.signingSensitive = sensitive
	return t
}

// WithAdditionalSigningProtection combines evidence for a scan; publication still fences the source registries.
func (t Tape) WithAdditionalSigningProtection(sensitive *signing.Sensitive) Tape {
	if sensitive == t.signingSensitive || !sensitive.Active() {
		return t
	}
	if !t.signingSensitive.Active() {
		return t.WithSigningProtection(sensitive)
	}
	merged := new(signing.Sensitive)
	merged.MergeFrom(t.signingSensitive)
	merged.MergeFrom(sensitive)
	return t.WithSigningProtection(merged)
}

// ExportSigningRegistry returns the registry attached to this tape snapshot.
func (t Tape) ExportSigningRegistry() *signing.Sensitive { return t.signingSensitive }

// WithUnprotectedClippedBodies prevents a snapshot from outliving its unsigned status.
func (t Tape) WithUnprotectedClippedBodies() Tape {
	t.unprotectedClippedBodies = true
	return t
}

// Compare effective YAML options with the values used by the typed runtime.
func checkDecodedSigning(root *yaml.Node, t Tape) error {
	match := func(node *yaml.Node, actual *signing.Config, path string) error {
		if node == nil && actual == nil {
			return nil
		}
		if node != nil && actual != nil {
			var config signing.Config
			if node.Decode(&config) == nil && config == *actual {
				return nil
			}
		}
		return fmt.Errorf("%s: signing differs after YAML decoding", path)
	}
	checkRules := func(node *yaml.Node, rules []fault.Rule, path string) error {
		nodes := yamlItems(node)
		for i, rule := range rules {
			var actual *signing.Config
			if value, exists := rule.Fault.Params["signing"]; exists {
				c, err := signing.Parse(value, path)
				if err != nil {
					return err
				}
				actual = &c
			}
			var source *yaml.Node
			if i < len(nodes) {
				source = yamlField(yamlField(yamlField(nodes[i], "fault"), "params"), "signing")
			}
			if err := match(source, actual, path); err != nil {
				return err
			}
		}
		return nil
	}
	if err := checkRules(yamlField(root, "rules"), t.Rules, "rules[].fault.params.signing"); err != nil {
		return err
	}
	changes := yamlItems(yamlField(root, "config_changes"))
	for i, change := range t.ConfigChanges {
		var rules *yaml.Node
		if i < len(changes) {
			rules = yamlField(changes[i], "rules")
		}
		if err := checkRules(rules, change.Rules, "config_changes[].rules[].fault.params.signing"); err != nil {
			return err
		}
	}
	steps := yamlItems(yamlField(root, "script"))
	for i, step := range t.Script {
		var actual *signing.Config
		if step.HTTP != nil {
			actual = step.HTTP.Signing
		}
		var source *yaml.Node
		if i < len(steps) {
			source = yamlField(yamlField(steps[i], "http"), "signing")
		}
		if err := match(source, actual, "script[].http.signing"); err != nil {
			return err
		}
	}
	return nil
}
