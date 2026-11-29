package execrun

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/tape"
)

func TestSigningExecRedactsAssertionDiagnostics(t *testing.T) {
	marker := strings.Repeat("a1", 32)
	for _, mode := range []string{"fresh", "preserve"} {
		t.Run(mode, func(t *testing.T) {
			app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/read" {
					conn, rw, err := w.(http.Hijacker).Hijack()
					if err != nil {
						return
					}
					defer conn.Close()
					fmt.Fprintf(rw, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n10000000000000000%s\r\n", marker)
					_ = rw.Flush()
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]string{"value": marker})
			}))
			defer app.Close()
			doc := execSigningReviewTape(t, app.URL, mode)
			doc.Assertions = []tape.Assertion{
				{Name: "mismatch", Direct: true, HTTPGet: "/", JSONEq: map[string]any{"value": "safe"}},
				{Name: "broken response", Direct: true, HTTPGet: "/read"},
			}
			t.Setenv("GD_SIGNING_REVIEW_CHILD", "1")
			r := Run(t.Context(), doc, Options{Command: signingReviewChild(), JSON: true, AllowZeroTraffic: true})
			raw, err := json.Marshal(r)
			text := string(raw)
			if err != nil || r.ExitCode != 1 || strings.Contains(text, marker) || !strings.Contains(text, "JSON value mismatch") || !strings.Contains(text, "could not read assertion response") {
				t.Fatal("signed exec did not use generic assertion diagnostics")
			}
		})
	}
}

func TestSigningPreserveSuppressesChildOutput(t *testing.T) {
	if os.Getenv("GD_SIGNING_REVIEW_CHILD") == "1" {
		fmt.Fprint(os.Stdout, strings.Repeat("e1", 32))
		fmt.Fprint(os.Stderr, strings.Repeat("f1", 32))
		return
	}
	t.Setenv("GD_SIGNING_REVIEW_CHILD", "1")
	doc := execSigningReviewTape(t, "http://127.0.0.1:1", "preserve")
	r := Run(t.Context(), doc, Options{Command: signingReviewChild(), JSON: true, AllowZeroTraffic: true})
	if r.ExitCode != 0 || r.Exec.StdoutBytes == 0 || r.Exec.StderrBytes == 0 || r.Exec.StdoutTail != "" || r.Exec.StderrTail != "" {
		t.Fatal("preserve child output was exposed")
	}
}

func TestSigningSuppressedOutputMarkedTruncated(t *testing.T) {
	t.Setenv("GD_SIGNING_REVIEW_CHILD", "1")
	doc := execSigningReviewTape(t, "http://127.0.0.1:1", "fresh")
	r := Run(t.Context(), doc, Options{Command: signingReviewChild(), JSON: true, AllowZeroTraffic: true})
	if r.ExitCode != 0 || !r.Exec.StdoutTruncated || !r.Exec.StderrTruncated {
		t.Fatal("suppressed nonempty output must be marked truncated")
	}
}

func signingReviewChild() []string {
	return []string{os.Args[0], "-test.run=^TestSigningPreserveSuppressesChildOutput$"}
}

func execSigningReviewTape(t *testing.T, target, mode string) tape.Tape {
	t.Helper()
	doc, err := tape.Decode(strings.NewReader(fmt.Sprintf(`version: 2
target: %s
rules:
  - id: dup
    enabled: true
    fault:
      type: dup-webhook
      params: {signing: {scheme: stripe, secret_env: STRIPE_WEBHOOK_SECRET, mode: %s}}
`, target, mode)))
	if err != nil {
		t.Fatal(err)
	}
	return doc
}
