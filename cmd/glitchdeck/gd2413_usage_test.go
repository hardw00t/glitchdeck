package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestGD2413CommandUsage(t *testing.T) {
	if os.Getenv("GD2413_USAGE_CHILD") == "1" {
		for i, arg := range os.Args {
			if arg == "--" {
				os.Exit(run(os.Args[i+1:]))
			}
		}
		os.Exit(99)
	}
	secret := "fixture-" + strings.Repeat("S", 24)
	for _, tc := range []struct{ name, usage string }{
		{"validate", "usage: glitchdeck validate [--json] <file...>"},
		{"ca", "usage: glitchdeck ca init|path|print [--ca-dir path]"},
		{"mcp", "usage: glitchdeck mcp [flags]"},
		{"version", "usage: glitchdeck version [--json]"},
		{"report", "usage: glitchdeck report [--github|--json|--junit] report.json"},
	} {
		for _, args := range [][]string{{"--unknown=" + secret}, {"--json=" + secret}, {"--json", "--unknown=" + secret}, {"unexpected", "extra"}} {
			if tc.name == "mcp" && strings.HasPrefix(args[0], "--json=") {
				args = []string{"--allow-exec=" + secret}
			}
			if tc.name == "validate" && args[0] == "unexpected" {
				continue
			}
			t.Run(tc.name+"/"+args[0], func(t *testing.T) {
				cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestGD2413CommandUsage$", "--", tc.name}, args...)...)
				cmd.Env = append(os.Environ(), "GD2413_USAGE_CHILD=1")
				var stdout, stderr bytes.Buffer
				cmd.Stdout, cmd.Stderr = &stdout, &stderr
				err := cmd.Run()
				exit, ok := err.(*exec.ExitError)
				diagnostic := stderr.String()
				var envelope struct {
					Message string `json:"message"`
				}
				if json.Unmarshal(stderr.Bytes(), &envelope) == nil {
					diagnostic = envelope.Message
				}
				if !ok || exit.ExitCode() != 2 || strings.Contains(stdout.String()+stderr.String(), secret) || diagnostic != tc.usage+"\n" && diagnostic != tc.usage {
					t.Fatalf("exit=%v stdout=%q stderr=%q", err, stdout.String(), stderr.String())
				}
			})
		}
		for _, help := range []string{"-h", "--help"} {
			t.Run(tc.name+"/"+help, func(t *testing.T) {
				cmd := exec.Command(os.Args[0], "-test.run=^TestGD2413CommandUsage$", "--", tc.name, help)
				cmd.Env = append(os.Environ(), "GD2413_USAGE_CHILD=1")
				var stdout, stderr bytes.Buffer
				cmd.Stdout, cmd.Stderr = &stdout, &stderr
				if err := cmd.Run(); err != nil || !strings.Contains(stdout.String(), tc.usage) || stderr.Len() != 0 {
					t.Fatalf("exit=%v stdout=%q stderr=%q", err, stdout.String(), stderr.String())
				}
			})
		}
	}
}
