package execrun

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/tape"
)

func TestGD2422StderrHeaderTail(t *testing.T) {
	secret := strings.Join([]string{"opaque", "fixture"}, "-")
	if mode := os.Getenv("GD2422_HEADER_TAIL"); mode != "" {
		switch mode {
		case "plain":
			fmt.Fprint(os.Stderr, "  Set-Cookie: sid="+secret)
		case "trace":
			fmt.Fprint(os.Stderr, "< X-API-Key: "+secret)
		case "offset":
			fmt.Fprint(os.Stderr, "0000: X-API-Key: "+secret)
		case "evicted":
			fmt.Fprint(os.Stderr, "< Set-Cookie: sid="+strings.Repeat("a", 12000)+secret)
		case "evicted with safe suffix":
			fmt.Fprint(os.Stderr, "< Set-Cookie: sid="+strings.Repeat("a", 12000)+secret+"\ncomplete line")
		case "completed":
			fmt.Fprint(os.Stderr, "< Set-Cookie: sid="+secret+"\n"+strings.Repeat("b", 12000)+"\ncomplete line")
		case "ordinary":
			fmt.Fprint(os.Stderr, "< Content-Type: application/json")
		}
		os.Exit(0)
	}
	for _, tc := range []struct{ mode, want string }{
		{"plain", ""}, {"trace", ""}, {"offset", ""}, {"evicted", ""},
		{"evicted with safe suffix", "complete line"},
		{"completed", strings.Repeat("b", 49) + "\ncomplete line"}, {"ordinary", "< Content-Type: application/json"},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			t.Setenv("GD2422_HEADER_TAIL", tc.mode)
			r := Run(t.Context(), tape.Tape{Version: 2, Target: "demo"}, Options{
				Command:   []string{os.Args[0], "-test.run=^TestGD2422StderrHeaderTail$"},
				TailBytes: 63, AllowZeroTraffic: true, JSON: true,
			})
			if r.ExitCode != 0 || r.Exec == nil || r.Exec.StderrBytes == 0 {
				t.Fatalf("expected a successful run with captured stderr, got exit %d: %v", r.ExitCode, r.Error)
			}
			if r.Exec.StderrTail != tc.want {
				t.Error("report retained a sensitive line or lost ordinary output")
			}
		})
	}
}

func TestGD2422StderrHeaderAcrossEvictionWrites(t *testing.T) {
	const limit = 63
	var header tailHeader
	stderr := tail{limit: limit, evictedHeader: &header}
	window := max(2*limit, limit+512)
	for _, chunk := range []string{"< X-API-Key: " + strings.Repeat("z", window-1), strings.Repeat("z", window)} {
		_, _ = stderr.Write([]byte(chunk))
	}
	if got := stderr.String(); got != "" {
		t.Fatal("header name and value separated by eviction escaped screening")
	}
}

func TestGD2422CommandOperands(t *testing.T) {
	secret := strings.Join([]string{"opaque", "fixture"}, "-")
	body := "username=fixture&password=" + secret
	for _, tc := range []struct {
		name string
		args []string
		hide int
	}{
		{"wget post", []string{"wget", "--post-data", body}, 2},
		{"wget attached post", []string{"wget", "--post-data=" + body}, 1},
		{"wget body", []string{"wget.exe", "--body-data", body}, 2},
		{"wget attached body", []string{"wget", "--body-data=" + body}, 1},
		{"docker short", []string{"docker", "login", "-p", secret}, 3},
		{"docker attached short", []string{"docker", "login", "-p" + secret}, 2},
		{"docker long", []string{"docker", "login", "--password", secret}, 3},
		{"docker attached long", []string{"docker", "login", "--password=" + secret}, 2},
		{"docker context", []string{"docker", "--context", "fixture", "login", "-p=" + secret}, 4},
		{"docker run", []string{"docker", "run", "login", "-p", "80:80"}, -1},
		{"redis short", []string{"redis-cli", "-a", secret, "PING"}, 2},
		{"redis attached short", []string{"redis-cli", "-a" + secret}, 1},
		{"docker username operand", []string{"docker", "login", "--username", "-p", "-p", secret}, 5},
		{"redis long", []string{"redis-cli", "--pass", secret}, 2},
		{"redis attached long", []string{"redis-cli", "--pass=" + secret}, 1},
		{"other executable", []string{"fixture", "--post-data", body, "-a", secret}, -1},
		{"redis host", []string{"redis-cli", "-h", "127.0.0.1", "-a", secret}, 4},
		{"redis cluster", []string{"redis-cli", "--cluster", "check", "127.0.0.1:6379", "-a", secret}, 5},
		{"redis command data", []string{"redis-cli", "ECHO", "-a", secret}, -1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := slices.Clone(tc.args)
			want := slices.Clone(tc.args)
			if tc.hide >= 0 {
				want[tc.hide] = "[redacted]"
			}
			got := reportCommand(tc.args)
			if !slices.Equal(got, want) || !slices.Equal(tc.args, original) {
				t.Error("unexpected report arguments or changed child arguments")
			}
		})
	}
}
