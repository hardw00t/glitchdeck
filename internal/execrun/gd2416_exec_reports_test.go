package execrun

import (
	"context"
	"io"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/tape"
)

func TestGD2416OpaqueBearerHeaders(t *testing.T) {
	for _, header := range []string{"Authorization", "Proxy-Authorization"} {
		for _, token := range []string{"opa" + "que", "abc+" + "def/ghi==", "a.b_" + "c-123"} {
			line := header + ": BeArEr " + token
			report := Envelope{Exec: &Exec{StdoutTail: line, StdoutBytes: int64(len(line))}}
			report.ScreenSigningOutput(nil)
			if report.Exec.StdoutTail != "" {
				t.Error("report retained an opaque bearer header")
			}
			for _, chunked := range []bool{false, true} {
				out := tail{limit: 64}
				input := header + ": Bearer" + strings.Repeat(" ", 700) + token + "\ncomplete line\n"
				if chunked {
					for _, c := range []byte(input) {
						_, _ = out.Write([]byte{c})
					}
				} else {
					_, _ = out.Write([]byte(input))
				}
				if got := out.String(); got != "complete line" {
					t.Errorf("retained bearer tail: %q", got)
				}
			}
		}
	}
}

func TestGD2416ProxyOptionsReportCopy(t *testing.T) {
	for _, flag := range []string{"--proxy", "--preproxy", "--socks4", "--socks4a", "--socks5", "--socks5-hostname"} {
		for _, expanded := range []bool{false, true} {
			f := flag
			if expanded {
				f = "--expand-" + flag[2:]
			}
			for _, attached := range []bool{false, true} {
				value := "alice:" + "private@127.0.0.1:8080"
				args := []string{"curl", f, value}
				want := []string{"curl", f, "[redacted]"}
				if attached {
					args = []string{"curl", f + "=" + value}
					want = []string{"curl", "[redacted]"}
				}
				original := append([]string(nil), args...)
				if got := RedactCommand(args); !reflect.DeepEqual(got, want) || !reflect.DeepEqual(args, original) {
					t.Errorf("%q: got %q, original %q", original, got, args)
				}
				if expanded {
					args = []string{"curl", f, "{{proxy}}"}
					want = []string{"curl", f, "[redacted]"}
					if attached {
						args = []string{"curl", f + "={{proxy}}"}
						want = []string{"curl", "[redacted]"}
					}
					if got := RedactCommand(args); !reflect.DeepEqual(got, want) {
						t.Errorf("%q: got %q, want %q", args, got, want)
					}
				}
			}
		}
	}
}

func TestGD2416BearerLiveOutputUnchanged(t *testing.T) {
	stdout, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdout.Close()
	old := os.Stdout
	os.Stdout = writer
	defer func() { os.Stdout = old }()
	line := "Proxy-Authorization: Bearer " + strings.Repeat(" ", 700) + "opaque-" + "secret\ncomplete line\n"
	result := Run(context.Background(), tape.Tape{Version: 2, Target: "demo"}, Options{
		Command:   []string{"sh", "-c", "printf '%s' \"$1\"", "sh", line},
		TailBytes: 64, AllowZeroTraffic: true,
	})
	_ = writer.Close()
	live, err := io.ReadAll(stdout)
	if err != nil || string(live) != line {
		t.Fatalf("live output changed: %q, %v", live, err)
	}
	if result.Error != nil || result.Exec == nil || result.Exec.StdoutTail != "complete line" {
		t.Fatalf("unexpected report: %+v", result.Exec)
	}
}

func TestGD2416BearerBufferedTerminalUnchanged(t *testing.T) {
	stdout, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer stdout.Close()
	old := os.Stdout
	os.Stdout = writer
	defer func() { os.Stdout = old }()
	token := "opaque-" + "fixture"
	line := "Authorization: Bearer" + strings.Repeat(" ", 700) + token + "\ncomplete line\n"
	result := Run(t.Context(), tape.Tape{Version: 2, Target: "demo"}, Options{
		Command:   []string{"sh", "-c", "printf '%s' \"$1\"", "sh", line},
		TailBytes: 64, AllowZeroTraffic: true, ProxyAuth: true,
	})
	_ = writer.Close()
	live, err := io.ReadAll(stdout)
	if err != nil || string(live) != token+"\ncomplete line\n" {
		t.Fatalf("buffered terminal output changed: %q, %v", live, err)
	}
	if result.Error != nil || result.Exec == nil || result.Exec.StdoutTail != "complete line" {
		t.Fatalf("unexpected report: %+v", result.Exec)
	}
}
