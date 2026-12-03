package execrun

import (
	"slices"
	"strings"
	"testing"
)

func TestGD2423FoldedCurlHeaders(t *testing.T) {
	secret := "opaque" + "-fixture"
	for _, prefix := range []string{"< ", "> ", "12:34:56.123456 [0-0] < "} {
		input := prefix + "Set-Cookie: first\n" + prefix + "\t" + secret + "\n" + prefix + "Content-Type: text/plain\n"
		want := prefix + "Content-Type: text/plain"
		text := input
		var truncated, verified bool
		screenImportedHeaders(&text, &truncated, &verified)
		if text != want || !truncated || !verified {
			t.Errorf("imported %q: got %q", prefix, text)
		}
		var header tailHeader
		out := tail{limit: 4096, evictedHeader: &header}
		_, _ = out.Write([]byte(input))
		if got := out.String(); got != want {
			t.Errorf("retained %q: got %q", prefix, got)
		}
	}
	text := "Set-Cookie: first\n\t> " + secret + "\nordinary\n"
	var truncated, verified bool
	screenImportedHeaders(&text, &truncated, &verified)
	if text != "ordinary" {
		t.Error("raw folded header was retained")
	}
}

func TestGD2423FoldedCurlHeaderAcrossEviction(t *testing.T) {
	secret := "opaque" + "-fixture"
	var header tailHeader
	out := tail{limit: 32, evictedHeader: &header}
	_, _ = out.Write([]byte("< Set-Cookie: " + strings.Repeat("x", 1200) + "\n< \t" + secret + "\nordinary\n"))
	if got := out.String(); got != "ordinary" {
		t.Errorf("retained folded header after eviction: %q", got)
	}
}

func TestGD2423RedisAuthReport(t *testing.T) {
	secret := "opaque" + "-fixture"
	for _, args := range [][]string{
		{"redis-cli", "--cluster", "call", "127.0.0.1:6379", "AUTH", secret},
		{"redis-cli", "--cluster", "call", "127.0.0.1:6379", "AUTH", "user", secret},
		{"redis-cli", "--quoted-input", `"AUTH"`, secret},
		{"redis-cli", "--quoted-input", `"\AUTH"`, secret},
		{"redis-cli", "--quoted-input", `"\x41UTH"`, "user", secret},
		{"redis-cli", "--quoted-input", `'AUTH'`, secret},
		{"redis-cli", "--quoted-input", ` A"UTH" `, secret},
		{"redis-cli", "--quoted-input", `AU'TH'`, secret},
		{"redis-cli", "--quoted-input", "--cluster", "call", "127.0.0.1:6379", `"AUTH"`, secret},
		{"redis-cli", "--cluster", "call", "--cluster-only-masters", "127.0.0.1:6379", "AUTH", secret},
	} {
		original := slices.Clone(args)
		report := RedactCommand(args)
		if report[len(report)-1] != "[redacted]" || !slices.Equal(args, original) {
			t.Errorf("redis report failed to redact or changed argv: %q", args[:len(args)-1])
		}
	}
	args := []string{"redis-cli", "--cluster", "call", "127.0.0.1:6379", "AUTH", "user", secret, "--cluster-only-masters", "--cluster-from-pass", secret}
	want := slices.Clone(args)
	want[6], want[9] = "[redacted]", "[redacted]"
	if got := RedactCommand(args); !slices.Equal(got, want) || args[6] != secret || args[9] != secret {
		t.Error("cluster AUTH with trailing options was not redacted in the report copy")
	}
	for _, args := range [][]string{
		{"redis-cli", "--cluster", "call", "127.0.0.1:6379", "ECHO", secret},
		{"redis-cli", "--quoted-input", `"ECHO"`, secret},
		{"redis-cli", "ECHO", "AUTH", secret},
	} {
		if got := RedactCommand(args); !slices.Equal(got, args) || !strings.Contains(got[len(got)-1], secret) {
			t.Errorf("ordinary command changed: %q", got)
		}
	}
}
