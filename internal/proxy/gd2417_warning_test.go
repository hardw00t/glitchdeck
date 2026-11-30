package proxy

import (
	"encoding/base64"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
)

func TestGD2417WarningLabels(t *testing.T) {
	secret := "sk_" + "live_" + strings.Repeat("a", 32)
	encoded := base64.StdEncoding.EncodeToString([]byte(secret))
	for _, tc := range []struct {
		name, rule, encoding, raw, want, absent string
		replay                                  bool
	}{
		{"replay credential", secret, "", "", "[redacted]", secret, true},
		{"replay decoded", encoded, "", "", "[redacted]", encoded, true},
		{"replay ordinary", "normal-rule", "", "", "normal-rule", "[redacted]", true},
		{"sse rule", encoded, "br", "br", "[redacted]", encoded, false},
		{"sse encoding", "normal-rule", encoded, encoded, "normal-rule", encoded, false},
		{"sse raw encoding", "normal-rule", "ordinary", encoded, "normal-rule", "ordinary", false},
		{"sse ordinary", "normal-rule", "br", "br", "normal-rule", "[redacted]", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := New(nil, fault.Config{}, nil)
			defer p.Close()
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			old := os.Stderr
			os.Stderr = w
			defer func() { os.Stderr = old; w.Close() }()
			rule := &fault.Rule{ID: tc.rule, Fault: fault.Fault{Type: "dup-webhook"}}
			if tc.replay {
				p.replayCapacity(0, 1, rule, "concurrent", 1, 1, "", 0)
			} else {
				p.skipUnsupportedSSE(0, rule, tc.encoding, tc.raw)
			}
			w.Close()
			out, err := io.ReadAll(r)
			if err != nil {
				t.Fatal(err)
			}
			warning := string(out)
			if !strings.Contains(warning, tc.want) || strings.Contains(warning, tc.absent) || (!strings.Contains(warning, "webhook replay capacity exceeded") && !strings.Contains(warning, "SSE fault skipped")) {
				t.Errorf("unexpected warning: %q", warning)
			}
		})
	}
}
