package execrun

import (
	"context"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/tape"
)

func TestGD2424RetainedJSONCredentials(t *testing.T) {
	secret := "synthetic" + "-opaque-value"
	for _, tc := range []struct {
		name, input, want string
		limit             int
	}{
		{"json", `before {"nested":{"api_key":"` + secret + `"}} after`, "before  after", 4096},
		{"oauth refresh", `{"issued":{"refresh\u005ftoken":"` + secret + `"},"expires_in":3600}`, "", 4096},
		{"multiline clipped", "{\n  \"api_key\": \"" + secret + "\",\n  \"padding\": \"" + strings.Repeat("x", 900) + "\"\n}\nafter", "after", 64},
		{"value clipped", `{"password":"` + strings.Repeat("x", 900) + secret + `"}` + "\nafter", "after", 64},
		{"unfinished oauth", `before {"refresh_token":"` + secret, "before", 4096},
		{"ordinary tail", "abcdefghijklm", "jklm", 4},
		{"safe json", `{"max_tokens":32}`, `{"max_tokens":32}`, 4096},
		{"corrupted SSE", "data: {\"text\":\"cut\n\ndata: {\"text\":\"next\"}\n\ndata: [DONE]\n", "data: {\"text\":\"cut\n\ndata: {\"text\":\"next\"}\n\ndata: [DONE]", 4096},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, chunked := range []bool{false, true} {
				out := tail{limit: tc.limit}
				if chunked {
					for i := 0; i < len(tc.input); i += 17 {
						_, _ = out.Write([]byte(tc.input[i:min(i+17, len(tc.input))]))
					}
				} else {
					_, _ = out.Write([]byte(tc.input))
				}
				if got := out.String(); got != tc.want {
					t.Errorf("chunked=%v: got %q, want %q", chunked, got, tc.want)
				}
			}
		})
	}
}

func TestGD2424JSONScreeningOnlyAffectsReports(t *testing.T) {
	stdout, stdoutWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdout.Close()
	stderr, stderrWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stderr.Close()
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = stdoutWriter, stderrWriter
	defer func() { os.Stdout, os.Stderr = oldOut, oldErr }()
	secret := "synthetic" + "-opaque-value"
	output := "{\"refresh_token\":\"" + secret + "\"}\nordinary\n"
	result := Run(context.Background(), tape.Tape{Version: 2, Target: "demo"}, Options{
		Command:          []string{"sh", "-c", "printf '%s' \"$1\"; printf '%s' \"$1\" >&2", "sh", output},
		AllowZeroTraffic: true,
	})
	stdoutWriter.Close()
	stderrWriter.Close()
	liveOut, outErr := io.ReadAll(stdout)
	liveErr, errErr := io.ReadAll(stderr)
	if outErr != nil || errErr != nil {
		t.Fatal(outErr, errErr)
	}
	if string(liveOut) != output || string(liveErr) != output {
		t.Fatal("live output changed")
	}
	if result.Error != nil || result.Exec == nil || result.Exec.StdoutTail != "ordinary" || result.Exec.StderrTail != "ordinary" {
		t.Fatalf("unexpected report: %+v", result.Exec)
	}
}
