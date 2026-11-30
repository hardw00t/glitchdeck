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
	if parseErr != nil {
		parseErr = errors.New(validateUsage)
	}
	if parseErr == nil {
		if len(files) == 0 {
			parseErr = errors.New(validateUsage)
		} else if i := slices.Index(files, "-"); i >= 0 && slices.Contains(files[i+1:], "-") {
			parseErr = errors.New("stdin (-) may be specified only once")
		}
	}
	results := []validationResult{}
	ok := parseErr == nil
	if parseErr != nil {
		if cli.JSONRequested(args) {
			*asJSON = true
			cli.Error(os.Stderr, "usage", parseErr, 2)
		} else {
			fmt.Fprintln(os.Stderr, parseErr)
		}
	} else {
		type warning struct {
			location, id string
			status       int
		}
		type loadedTape struct {
			result   validationResult
			warnings []warning
		}
		var loaded []loadedTape
		const diagnosticLimit = 1 << 20
		remaining := diagnosticLimit
		omitted := false
		var registry signing.Sensitive
		for _, path := range files {
			t, err := readValidationTape(path)
			tape.ObserveConfiguredSigning(t, &registry)
			item := loadedTape{result: validationResult{File: path, OK: err == nil, Version: t.Version, Name: t.Name, Rules: len(t.Rules)}}
			if !*asJSON {
				item.result.Name = ""
			}
			if err != nil {
				item.result.Error = err.Error()
			}
			size := len(item.result.File) + len(item.result.Name) + len(item.result.Error) + 128
			if size > remaining {
				omitted = true
				continue
			}
			remaining -= size
			if err == nil {
				collect := func(location string, rules []fault.Rule) {
					for index, rule := range rules {
						status := fault.Int(rule.Fault.Params, "status", 429)
						if rule.Fault.Type == "rate-limit" && fault.String(rule.Fault.Params, "provider", "none") == "anthropic" && status != 429 && status != 529 && status != 503 {
							label := fmt.Sprintf("%s[%d]", location, index)
							size := len(label) + len(rule.ID) + 128
							if size > remaining {
								omitted = true
								continue
							}
							remaining -= size
							item.warnings = append(item.warnings, warning{label, rule.ID, status})
						}
					}
				}
				collect("rules", t.Rules)
				for i, change := range t.ConfigChanges {
					collect(fmt.Sprintf("config_changes[%d].rules", i), change.Rules)
				}
			}
			loaded = append(loaded, item)
		}
		sensitive := func(value string) bool {
			return tape.SensitiveLabel(&registry, value)
		}
		for _, item := range loaded {
			result := item.result
			if sensitive(result.Name) {
				result.Name = "[redacted]"
			}
			if sensitive(result.File) {
				result.File = "[redacted]"
			}
			if !result.OK {
				ok = false
				if tape.SensitiveError(&registry, result.Error) {
					result.Error = "invalid tape: [redacted]"
				}
			}
			for _, w := range item.warnings {
				label := w.location
				if w.id != "" && !sensitive(w.id) {
					label += " (" + w.id + ")"
				}
				fmt.Fprintf(os.Stderr, "warning: rule %s: unusual Anthropic rate-limit status %d\n", label, w.status)
			}
			if *asJSON {
				results = append(results, result)
			} else if result.OK {
				fmt.Println("OK", result.File)
			} else {
				fmt.Printf("INVALID %s: %s\n", result.File, result.Error)
			}
		}
		if omitted {
			ok = false
			if *asJSON {
				results = append(results, validationResult{Error: "additional diagnostics omitted"})
			} else {
				fmt.Println("INVALID: additional diagnostics omitted")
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
