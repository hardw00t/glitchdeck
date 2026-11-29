package tape

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/signing"
)

// S5: streaming clients must observe informational, final and trailing signing headers.
func TestS5StreamAndGRPCObserveSigningHeaders(t *testing.T) {
	var raw [4][32]byte
	for i := range raw {
		if _, err := rand.Read(raw[i][:]); err != nil {
			t.Fatal(err)
		}
	}
	var values [4]string
	for i := range raw {
		values[i] = hex.EncodeToString(raw[i][:])
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Stripe-Signature", "v1="+values[1])
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Set("Stripe-Signature", "v1="+values[2])
		w.Header().Set("Trailer", "Stripe-Signature")
		if strings.HasPrefix(r.URL.Path, "/stream") {
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprint(w, "data: [DONE]\n\n")
		} else {
			w.Header().Set("Content-Type", "application/grpc")
			w.Header().Add("Trailer", "Grpc-Status")
			fmt.Fprint(w, "body")
			w.Header().Set("Grpc-Status", "0")
		}
		w.Header().Set("Stripe-Signature", "v1="+values[3])
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	for _, grpc := range []bool{false, true} {
		registry := new(signing.Sensitive)
		if grpc {
			if _, err := runGRPCObserved(context.Background(), server.URL, GRPC{Path: "/grpc", Proto: "h2"}, registry, roots); err != nil {
				t.Fatal(err)
			}
		} else {
			runStreamWithAdmission(context.Background(), server.URL, Stream{Path: "/stream", Proto: "h2", Headers: map[string]string{"Stripe-Signature": "v1=" + values[0]}}, nil, "", nil, nil, false, registry, roots)
			if !registry.Matches(values[0]) {
				t.Fatal("request header was not observed")
			}
		}
		for i := 1; i < len(values); i++ {
			if !registry.Matches(values[i]) {
				t.Fatalf("response signing header %d was not observed", i)
			}
		}
	}
}

// S8: screen operands before formatting while retaining useful mismatch categories.
func TestS8StreamAssertionScreensOperands(t *testing.T) {
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	value := hex.EncodeToString(raw[:])
	registry := new(signing.Sensitive)
	registry.ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + value}})
	d := assertionDiagnostics{sensitive: registry, screenCredentials: true}
	got := checkStreamScreened(Assertion{ExpectSSE: &SSEExpect{End: value, Terminal: "safe"}}, streamEvidence{Inspected: true, End: "eof", Terminal: value}, &d)
	if len(got) != 2 || !strings.Contains(got[0], "end: expected [redacted], got eof") || !strings.Contains(got[1], "terminal: expected safe, got [redacted]") {
		t.Fatal("unexpected screened diagnostics")
	}
	credential := "n" + "pm_" + strings.Repeat("a", 36)
	got = checkStreamScreened(Assertion{ExpectSSE: &SSEExpect{End: credential}}, streamEvidence{Inspected: true, End: "eof"}, &d)
	if len(got) != 1 || got[0] != "end: expected [redacted], got eof" {
		t.Fatal("credential classifier did not screen stream assertion")
	}
}

// S8: the screened run uses the classifier and registry on real SSE outcomes.
func TestS8ScreenedRunKeepsStreamMismatchPath(t *testing.T) {
	credential := "n" + "pm_" + strings.Repeat("C", 36)
	digest := strings.Repeat("ad", 32)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Stripe-Signature", "v1="+digest)
		fmt.Fprintf(w, "event: %s\ndata: {}\n\n", digest)
	}))
	defer server.Close()
	doc := Tape{Version: 2, Target: server.URL,
		Rules: []fault.Rule{{ID: "stream", Enabled: true, Match: fault.Match{PathPrefix: "/stream"},
			Fault: fault.Fault{Type: "sse-glitch", Params: map[string]any{"action": "drop", "every": 100, "done_events": []string{credential, digest}}}}},
		Script:     []Step{{Name: "stream", Stream: &Stream{Path: "/stream"}}},
		Assertions: []Assertion{{StreamStep: "stream", ExpectSSE: &SSEExpect{Terminal: credential}}},
	}
	results, _, err := RunWithScreenedAssertions(t.Context(), doc, "")
	if err != nil || len(results) != 1 || len(results[0].Failures) != 1 ||
		results[0].Failures[0] != "terminal: expected [redacted], got [redacted]" {
		t.Fatal("stream mismatch path or operand screening was lost")
	}
}
