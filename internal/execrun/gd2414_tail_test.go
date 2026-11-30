package execrun

import (
	"context"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/tape"
)

func TestGD2414TailDiscardsLineWhenLookbehindLost(t *testing.T) {
	credential := "dXNlcj" + "pwYXNz"
	for _, chunks := range []bool{false, true} {
		t.Run(map[bool]string{false: "single-write", true: "chunked"}[chunks], func(t *testing.T) {
			out := tail{limit: 64}
			input := "Authorization: Basic" + strings.Repeat(" ", 700) + credential + "\ncomplete line\n"
			if chunks {
				for _, part := range []string{input[:300], input[300:600], input[600:]} {
					_, _ = out.Write([]byte(part))
				}
			} else {
				_, _ = out.Write([]byte(input))
			}
			if got := out.String(); got != "complete line" {
				t.Fatalf("tail retained a partial line: %q", got)
			}
		})
	}
}

func TestGD2414TailPreservesUnclippedFirstLine(t *testing.T) {
	out := tail{limit: 64}
	_, _ = out.Write([]byte("first line\nsecond line\n"))
	if got := out.String(); got != "first line\nsecond line" {
		t.Fatalf("unclipped tail = %q", got)
	}
}

func TestGD2414TailKeepsLiveOutput(t *testing.T) {
	stdout, stdoutWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdout.Close()
	stderr, stderrWriter, err := os.Pipe()
	if err != nil {
		stdoutWriter.Close()
		t.Fatal(err)
	}
	defer stderr.Close()
	oldOut, oldErr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = stdoutWriter, stderrWriter
	defer func() { os.Stdout, os.Stderr = oldOut, oldErr }()
	credential := "dXNlcj" + "pwYXNz"
	line := "Authorization: Basic" + strings.Repeat(" ", 700) + credential + "\ncomplete line\n"
	result := Run(context.Background(), tape.Tape{Version: 2, Target: "demo"}, Options{
		Command:   []string{"sh", "-c", "printf '%s' \"$1\"; printf '%s' \"$1\" >&2", "sh", line},
		TailBytes: 64, AllowZeroTraffic: true,
	})
	stdoutWriter.Close()
	stderrWriter.Close()
	liveOut, outErr := io.ReadAll(stdout)
	liveErr, errErr := io.ReadAll(stderr)
	if outErr != nil || errErr != nil {
		t.Fatal(outErr, errErr)
	}
	if string(liveOut) != line || string(liveErr) != line {
		t.Fatal("live stdout or stderr changed")
	}
	if result.Error != nil || result.Exec == nil || result.Exec.StdoutTail != "complete line" || result.Exec.StderrTail != "complete line" {
		t.Fatalf("unexpected report: %+v", result.Exec)
	}
}
