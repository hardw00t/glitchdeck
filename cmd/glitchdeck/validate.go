package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/hardw00t/glitchdeck/internal/cli"
	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/tape"
)

var validateStdin io.Reader = os.Stdin

type validationResult struct {
	File    string `json:"file"`
	OK      bool   `json:"ok"`
	Version int    `json:"version"`
	Name    string `json:"name"`
	Rules   int    `json:"rules"`
	Error   string `json:"error,omitempty"`
}

func validateCommand(args []string) int {
	f := flag.NewFlagSet("validate", flag.ContinueOnError)
	f.SetOutput(io.Discard)
	asJSON := f.Bool("json", false, "JSON output")
	const validateUsage = "usage: glitchdeck validate [--json] <file...>"
	if showCommandHelp(f, args, validateUsage) {
		return 0
	}
	flags, files := cli.SplitArgs(args)
	parseErr := f.Parse(flags)
	if parseErr == nil {
		if len(files) == 0 {
			parseErr = errors.New(validateUsage)
		} else if i := slices.Index(files, "-"); i >= 0 && slices.Contains(files[i+1:], "-") {
			parseErr = errors.New("stdin (-) may be specified only once")
		}
	}
	results := make([]validationResult, 0, len(files))
	ok := parseErr == nil
	if parseErr != nil {
		if cli.JSONRequested(args) {
			*asJSON = true
			cli.Error(os.Stderr, "usage", parseErr, 2)
		} else {
			fmt.Fprintln(os.Stderr, parseErr)
		}
	} else {
		for _, path := range files {
			t, err := readValidationTape(path)
			var registry signing.Sensitive
			for _, step := range t.Script {
				if step.HTTP != nil && step.HTTP.Signing != nil && step.HTTP.Signing.Validate("signing") == nil {
					step.HTTP.Signing.ObserveSecret(&registry)
				}
			}
			registerRules := func(rules []fault.Rule) {
				for _, rule := range rules {
					rule.Enabled = true
					if config, ok := rule.FreshSigning(); ok {
						config.ObserveSecret(&registry)
					}
				}
			}
			registerRules(t.Rules)
			for _, change := range t.ConfigChanges {
				registerRules(change.Rules)
			}
			sensitive := func(value string) bool {
				return registry.Matches(value) || signing.MatchesCredential(value)
			}
			name := t.Name
			if sensitive(name) {
				name = "[redacted]"
			}
			if registry.Matches(path) {
				path = "[redacted]"
			}
			result := validationResult{File: path, OK: err == nil, Version: t.Version, Name: name, Rules: len(t.Rules)}
			if err != nil {
				ok = false
				result.Error = err.Error()
				if sensitive(result.Error) || matchesQuotedValidationLabel(&registry, result.Error) {
					result.Error = "invalid tape: [redacted]"
				}
			}
			if err == nil {
				warn := func(location string, rules []fault.Rule) {
					for index, rule := range rules {
						status := fault.Int(rule.Fault.Params, "status", 429)
						if rule.Fault.Type == "rate-limit" && fault.String(rule.Fault.Params, "provider", "none") == "anthropic" && status != 429 && status != 529 && status != 503 {
							label := fmt.Sprintf("%s[%d]", location, index)
							if rule.ID != "" && !sensitive(rule.ID) {
								label += " (" + rule.ID + ")"
							}
							fmt.Fprintf(os.Stderr, "warning: rule %s: unusual Anthropic rate-limit status %d\n", label, status)
						}
					}
				}
				warn("rules", t.Rules)
				for i, change := range t.ConfigChanges {
					warn(fmt.Sprintf("config_changes[%d].rules", i), change.Rules)
				}
			}
			if *asJSON {
				results = append(results, result)
			} else if result.OK {
				fmt.Println("OK", path)
			} else {
				fmt.Printf("INVALID %s: %s\n", path, result.Error)
			}
		}
	}
	if *asJSON {
		if err := json.NewEncoder(os.Stdout).Encode(map[string]any{
			"schema": "glitchdeck.v2", "command": "validate", "ok": ok, "results": results,
		}); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
	}
	if !ok {
		return 2
	}
	return 0
}

func matchesQuotedValidationLabel(registry *signing.Sensitive, message string) bool {
	if !registry.Active() {
		return false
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
		if registry.Matches(label) {
			return true
		}
		message = message[len(quoted):]
	}
}

func readValidationTape(path string) (tape.Tape, error) {
	if path == "-" {
		const limit = 1 << 20
		data, err := io.ReadAll(io.LimitReader(validateStdin, limit+1))
		if len(data) > limit {
			return tape.Tape{}, errors.New("stdin exceeds 1 MiB limit")
		}
		if err != nil {
			return tape.Tape{}, err
		}
		return tape.Decode(bytes.NewReader(data))
	}
	file, err := os.Open(path)
	if err != nil {
		return tape.Tape{}, err
	}
	defer file.Close()
	return tape.Decode(file)
}
