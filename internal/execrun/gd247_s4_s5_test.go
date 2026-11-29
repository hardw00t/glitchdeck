package execrun

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/tape"
)

func TestGD247_S4_TLSPasswordOptions(t *testing.T) {
	value := "ordinary-private-value"
	for _, flag := range []string{"--tlspassword", "--proxy-tlspassword"} {
		for _, inline := range []bool{false, true} {
			args := []string{"curl", flag, value, "plain"}
			want := []string{"curl", flag, "[redacted]", "plain"}
			if inline {
				args = []string{"curl", flag + "=" + value, "plain"}
				want = []string{"curl", "[redacted]", "plain"}
			}
			original := append([]string(nil), args...)
			if got := reportCommand(args); !reflect.DeepEqual(got, want) || !reflect.DeepEqual(args, original) {
				t.Errorf("option %s inline=%v was not safely reported", flag, inline)
			}
		}
	}
}

func TestGD247_S5_TruncatedUnsignedTailBoundary(t *testing.T) {
	credential := "AK" + "IA" + strings.Repeat("A", 16)
	for _, tc := range []struct {
		name, output string
		limit        int
		want         string
	}{
		{"split credential", strings.Repeat("x", 9000) + credential + strings.Repeat(".", 505), 512, ""},
		{"ordinary", "12345678", 4, "5678"},
		{"long ordinary", strings.Repeat("x", 5000), 4, "xxxx"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Run(context.Background(), tape.Tape{Version: 2, Target: "demo"}, Options{
				Command:     []string{"sh", "-c", "printf %s \"$1\"; printf %s \"$1\" >&2", "sh", tc.output},
				DetachStdio: true, TailBytes: tc.limit, AllowZeroTraffic: true,
			})
			if r.Error != nil || r.Exec == nil || r.Exec.StdoutTail != tc.want || r.Exec.StderrTail != tc.want || !r.Exec.StdoutTruncated || !r.Exec.StderrTruncated {
				t.Error("truncated output was not screened safely")
			}
		})
	}
	t.Run("utf8 conversion clipping", func(t *testing.T) {
		r := Run(context.Background(), tape.Tape{Version: 2, Target: "demo"}, Options{
			Command:     []string{"sh", "-c", "printf 'a\\377bc'; printf 'a\\377bc' >&2"},
			DetachStdio: true, TailBytes: 4, AllowZeroTraffic: true,
		})
		if r.Error != nil || r.Exec == nil || r.Exec.StdoutTail != "bc" || r.Exec.StderrTail != "bc" || !r.Exec.StdoutTruncated || !r.Exec.StderrTruncated {
			t.Error("UTF-8 conversion clipping was not reported as truncated")
		}
	})
	for _, stdout := range []bool{true, false} {
		x := &Exec{StdoutBytes: 20, StderrBytes: 20}
		if stdout {
			x.StdoutTail, x.StdoutTruncated = "suffix", true
		} else {
			x.StderrTail, x.StderrTruncated = "suffix", true
		}
		(&Envelope{Exec: x}).ScreenSigningOutput(nil)
		if x.StdoutTail != "" || x.StderrTail != "" {
			t.Error("unverified report tail was retained")
		}
	}
}

func TestGD247_S5_ChattyUnsignedTail(t *testing.T) {
	r := Run(context.Background(), tape.Tape{Version: 2, Target: "demo"}, Options{
		Command:     []string{"sh", "-c", "i=0; while [ \"$i\" -lt 64 ]; do printf '%0256d' \"$i\"; i=$((i+1)); done; printf end"},
		DetachStdio: true, TailBytes: 512, AllowZeroTraffic: true,
	})
	want := strings.Repeat("0", 251) + "62" + strings.Repeat("0", 254) + "63end"
	if r.Error != nil || r.Exec == nil || r.Exec.StdoutBytes != 64*256+3 || !r.Exec.StdoutTruncated || r.Exec.StdoutTail != want {
		t.Fatal("chatty child did not retain its exact unsigned tail")
	}
}

func TestGD247_S5_SingleLargeWriteTail(t *testing.T) {
	const limit = 512
	out := tail{limit: limit}
	want := strings.Repeat("x", limit-3) + "end"
	p := []byte(strings.Repeat("q", 9000) + want)
	if n, err := out.Write(p); n != len(p) || err != nil {
		t.Fatal("tail write failed")
	}
	if len(out.b) != 2*limit || out.String() != want {
		t.Fatal("single large write did not retain the context and exact tail")
	}
	x := &Exec{StdoutTail: out.String(), StdoutBytes: out.total, StdoutTruncated: true}
	x.stdoutBoundaryVerified = out.boundaryVerified()
	(&Envelope{Exec: x}).ScreenSigningOutput(nil)
	if x.StdoutTail != want || !x.StdoutTruncated {
		t.Fatal("single large write did not retain its exact unsigned tail")
	}
}
