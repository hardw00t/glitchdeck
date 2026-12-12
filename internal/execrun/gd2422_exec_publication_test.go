package execrun

import (
	"reflect"
	"strings"
	"testing"
)

func TestGD2422ExecClientOperands(t *testing.T) {
	secret := "fixture" + "-private-value"
	cases := [][]string{
		{"wget", "--post-data", secret},
		{"wget", "--post-d=" + secret},
		{"wget", "--body-d", secret},
		{"wget", "-O", "--", "--post-data", secret},
		{"wget", "-O", "--post-data", "--post-data", secret},
		{"busybox", "wget", "--post-data", secret},
		{"docker", "-Dc", "context", "login", "-p", secret},
		{"redis-cli", "--cluster", "create", "--cluster-from-pass", secret},
		{"redis-cli", "--cluster", "create", "--cluster-from-pass=" + secret},
	}
	for _, args := range cases {
		original := append([]string(nil), args...)
		got := reportCommand(args)
		if strings.Contains(strings.Join(got, " "), secret) || !reflect.DeepEqual(args, original) {
			t.Errorf("reportCommand(%q) = %q, input now %q", original[:len(original)-1], got, args)
		}
	}
	for _, args := range [][]string{{"wget", "--post-file", "safe.txt"}, {"docker", "-Dc", "context", "ps"}, {"redis-cli", "--cluster", "create", "--cluster-from-user", "safe-user"}} {
		if got := reportCommand(args); !reflect.DeepEqual(got, args) {
			t.Errorf("safe command %q became %q", args, got)
		}
	}
}

func TestGD2422ExecTraceHeaderTail(t *testing.T) {
	secret := "fixture" + "-private-value"
	trace := "safe-before\n<= Recv header, 160 bytes (0xa0)\n0000: Set-Cookie: " + strings.Repeat("x", 45) + "\n0040: " + secret + "\n<= Recv data, 5 bytes (0x5)\n0000: safe-body\nsafe-after\n"
	for _, limit := range []int{512, 70} {
		var header tailHeader
		tail := tail{limit: limit, evictedHeader: &header}
		for i := 0; i < len(trace); i += 7 {
			end := min(i+7, len(trace))
			_, _ = tail.Write([]byte(trace[i:end]))
		}
		got := tail.String()
		if strings.Contains(got, secret) || !strings.Contains(got, "safe-after") || !strings.Contains(got, "safe-body") {
			t.Errorf("limit %d: unsafe or missing safe output: %q", limit, got)
		}
	}
	var header tailHeader
	tail := tail{limit: 80, evictedHeader: &header}
	trace = "<= Recv header, 4096 bytes (0x1000)\n0000: Set-Cookie: " + strings.Repeat("x", 900) + "\n0040: " + secret + "\n<= Recv data, 5 bytes (0x5)\n0000: safe-body\nsafe-after\n"
	_, _ = tail.Write([]byte(trace))
	if got := tail.String(); strings.Contains(got, secret) || !strings.Contains(got, "safe-after") || !strings.Contains(got, "safe-body") {
		t.Errorf("evicted header: unsafe or missing safe output: %q", got)
	}
}

func TestGD2422ExecTracePrefixVariants(t *testing.T) {
	secret := "fixture" + "-private-value"
	for _, trace := range []string{
		"07:21:54.562211 [0-0] <= Recv header, 80 bytes (0x50)\n0000: Set-Cookie: fixture\n0040: " + secret + "\nsafe suffix\n",
		"0000: Set-Cookie: fixture\n0040: " + secret + "\n0000: ordinary next block\nsafe suffix\n",
	} {
		var header tailHeader
		out := tail{limit: 512, evictedHeader: &header}
		_, _ = out.Write([]byte(trace))
		if got := out.String(); strings.Contains(got, secret) || !strings.Contains(got, "safe suffix") {
			t.Error("trace continuation leaked or ordinary diagnostics were lost")
		}
	}
}
