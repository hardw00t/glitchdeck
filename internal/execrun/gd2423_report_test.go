package execrun

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/tape"
)

func TestGD2423ExecHeaderTails(t *testing.T) {
	secret := strings.Join([]string{"opaque", "cookie"}, "-")
	output := "< Set-Cookie: session=" + secret + "\ncomplete line\n"
	if os.Getenv("GD2423_OUTPUT") == "yes" {
		fmt.Fprint(os.Stdout, output)
		fmt.Fprint(os.Stderr, output)
		os.Exit(0)
	}
	t.Setenv("GD2423_OUTPUT", "yes")
	for _, limit := range []int{4096, len(secret) + len("\ncomplete line\n")} {
		e := Run(t.Context(), tape.Tape{Version: 2, Target: "demo"}, Options{
			Command: []string{os.Args[0], "-test.run=^TestGD2423ExecHeaderTails$"}, JSON: true, TailBytes: limit, AllowZeroTraffic: true,
		})
		if e.ExitCode != 0 || e.Exec == nil {
			t.Fatalf("exec failed: %v", e.Error)
		}
		if e.Exec.StdoutTail != "complete line" || e.Exec.StderrTail != "complete line" {
			t.Errorf("limit %d: retained streams did not remove headers and preserve the ordinary line", limit)
		}
	}
	e := Envelope{Exec: &Exec{StdoutTail: output, StderrTail: output, StdoutBytes: int64(len(output)), StderrBytes: int64(len(output))}}
	e.ScreenSigningOutput(nil)
	e.ScreenSigningOutput(nil)
	if e.Exec.StdoutTail != "complete line" || e.Exec.StderrTail != "complete line" || !e.Exec.StdoutTruncated || !e.Exec.StderrTruncated {
		t.Error("imported tails did not remove headers and preserve the ordinary line")
	}
}

func TestGD2423FoldedHeaderTails(t *testing.T) {
	secret := strings.Join([]string{"opaque", "cookie"}, "-")
	output := "Set-Cookie: session=\r\n\t" + secret + "\r\nordinary"
	var header tailHeader
	retained := tail{limit: 4096, evictedHeader: &header}
	retained.Write([]byte(output))
	if got := retained.String(); got != "ordinary" {
		t.Fatal("retained tail exposed folded header content or lost ordinary output")
	}
	e := Envelope{Exec: &Exec{StdoutTail: output, StderrTail: output}}
	e.ScreenSigningOutput(nil)
	if e.Exec.StdoutTail != "ordinary" || e.Exec.StderrTail != "ordinary" {
		t.Fatal("imported tails exposed folded header content or lost ordinary output")
	}
}

func TestGD2423RedisPositionalAuth(t *testing.T) {
	secret := strings.Join([]string{"opaque", "password"}, "-")
	for _, args := range [][]string{
		{"redis-cli", "AUTH", secret},
		{"redis-cli", "-h", "127.0.0.1", "auth", "fixture-user", secret},
		{"redis-cli", "AUTH", "fixture-user", "-" + secret},
		{"redis-cli", "--", "AUTH", secret},
		{"redis-cli", "--", "AUTH", "fixture-user", secret},
		{"redis-cli", "ECHO", "AUTH", secret},
	} {
		original := slices.Clone(args)
		want := slices.Clone(args)
		if !slices.Contains(args, "ECHO") {
			want[len(want)-1] = "[redacted]"
		}
		if got := RedactCommand(args); !slices.Equal(got, want) || !slices.Equal(args, original) {
			t.Errorf("report or child argv changed incorrectly for %s", strings.Join(args[:len(args)-1], " "))
		}
	}
}
