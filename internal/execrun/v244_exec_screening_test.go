package execrun

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/tape"
)

func TestDirectAssertionScreensInformationalHeadersAndIncompleteTrailers(t *testing.T) {
	digest := strings.Repeat("a1", 16) + strings.Repeat("b2", 16)
	for _, incomplete := range []bool{false, true} {
		name := "informational"
		if incomplete {
			name = "incomplete trailer"
		}
		t.Run(name, func(t *testing.T) {
			var sensitive signing.Sensitive
			if incomplete {
				sensitive.ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + strings.Repeat("c3", 32)}})
			}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				if incomplete {
					w.Header().Set("Trailer", "Stripe-Signature")
				} else {
					w.Header().Set("Stripe-Signature", "v1="+digest)
					w.WriteHeader(http.StatusEarlyHints)
					w.Header().Del("Stripe-Signature")
				}
				fmt.Fprintf(w, `{"value":%q}`, digest)
				if incomplete {
					io.WriteString(w, strings.Repeat(" ", 4<<20))
					w.Header().Set("Stripe-Signature", "v1="+digest)
				}
			}))
			defer server.Close()
			doc := tape.Tape{Assertions: []tape.Assertion{{Name: "check", Direct: true, HTTPGet: "/", JSONEq: map[string]any{"value": "expected"}}}}
			results := assertions(context.Background(), doc, "", server.URL, "", nil, nil, func() *signing.Sensitive { return &sensitive })
			if len(results) != 1 || len(results[0].Failures) == 0 || strings.Contains(strings.Join(results[0].Failures, " "), digest) {
				t.Fatal("assertion disclosed a response value")
			}
		})
	}
}

func TestNoProxyWarningScreensOriginalValues(t *testing.T) {
	secret := "private" + "host.example"
	t.Setenv("GD_V244_WARNING_KEY", secret)
	t.Setenv("NO_PROXY", secret)
	t.Setenv("no_proxy", "")
	doc, err := tape.Decode(strings.NewReader(fmt.Sprintf(`version: 2
target: http://%s
rules:
  - id: delivery
    enabled: true
    fault:
      type: dup-webhook
      params: {signing: {scheme: stripe, secret_env: GD_V244_WARNING_KEY}}
`, secret)))
	if err != nil {
		t.Fatal("could not decode test tape")
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = writer
	result := Run(context.Background(), doc, Options{Target: "http://" + secret, Command: []string{"sh", "-c", "true"}, AllowZeroTraffic: true})
	os.Stderr = old
	writer.Close()
	output, _ := io.ReadAll(reader)
	reader.Close()
	if !result.OK || !strings.Contains(string(output), "no_proxy:") || strings.Contains(string(output), secret) {
		t.Fatal("NO_PROXY warning did not safely report the dropped entry")
	}
}
