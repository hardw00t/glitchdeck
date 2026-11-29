package execrun

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/tape"
)

func TestReplayListenerObservesRequestTrailers(t *testing.T) {
	if os.Getenv("GD_TRAILER_CHILD") != "" {
		digest := strings.Repeat("ab", 16) + strings.Repeat("cd", 16)
		target, err := url.Parse(os.Getenv("GLITCHDECK_TARGET"))
		if err != nil {
			t.Fatal("request setup failed")
		}
		conn, err := net.DialTimeout("tcp", target.Host, 3*time.Second)
		if err != nil {
			t.Fatal("replay listener connection failed")
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		// An undeclared trailer is assigned to the server-owned request at EOF.
		_, err = fmt.Fprintf(conn, "POST /%s HTTP/1.1\r\nHost: %s\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n7\r\npayload\r\n0\r\nStripe-Signature: %s\r\n\r\n", digest, target.Host, "v1="+digest)
		if err != nil {
			t.Fatal("request write failed")
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal("request failed")
		}
		resp.Body.Close()
		return
	}
	t.Setenv("GD_TRAILER_CHILD", "1")
	digest := strings.Repeat("ab", 16) + strings.Repeat("cd", 16)
	doc := tape.Tape{Version: 3, Target: "http://example.test", Cassettes: []tape.Cassette{{Request: tape.CassetteRequest{Method: "GET", Path: "/"}, Response: tape.CassetteResponse{Status: 200}}}, Rules: []fault.Rule{{ID: "buffer", Enabled: true, Match: fault.Match{PathPrefix: "/"}, Fault: fault.Fault{Type: "dup-webhook", Params: map[string]any{"count": 2}}}}}
	result := Run(context.Background(), doc, Options{Mode: "replay", JSON: true, AllowZeroTraffic: true, Command: []string{os.Args[0], "-test.run=^TestReplayListenerObservesRequestTrailers$"}})
	raw, err := json.Marshal(result)
	if err != nil || result.ExitCode != 1 || len(result.Diff) == 0 || strings.Contains(string(raw), digest) {
		t.Fatal("replay result did not safely report the cassette miss")
	}
}

func TestDirectAssertionIncompleteDeclaredTrailerHidesMismatch(t *testing.T) {
	digest := strings.Repeat("ab", 16) + strings.Repeat("cd", 16)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Trailer", "Stripe-Signature")
		fmt.Fprintf(w, `{"value":%q}`, digest)
		io.WriteString(w, strings.Repeat(" ", 4<<20))
		w.Header().Set("Stripe-Signature", "v1="+digest)
	}))
	defer server.Close()
	var sensitive signing.Sensitive
	doc := tape.Tape{Assertions: []tape.Assertion{{Direct: true, HTTPGet: "/", JSONEq: map[string]any{"value": "expected"}}}}
	result := assertions(context.Background(), doc, "", server.URL, "", nil, nil, func() *signing.Sensitive { return &sensitive })
	if len(result) != 1 || len(result[0].Failures) == 0 || strings.Contains(strings.Join(result[0].Failures, " "), digest) {
		t.Fatal("incomplete declared trailer exposed a mismatch value")
	}
}

func TestDirectAssertionTrailerReadErrorUsesFixedDiagnostic(t *testing.T) {
	secret := "private" + "trailer-value"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		if r.URL.Path == "/plain" {
			fmt.Fprint(rw, "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n")
			rw.Flush()
			return
		}
		trailer := ""
		if r.URL.Path == "/trailer" {
			trailer = "Trailer: X-Test\r\n"
		}
		fmt.Fprintf(rw, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n%s\r\n0\r\ninvalid %s\r\n\r\n", trailer, secret)
		rw.Flush()
	}))
	defer server.Close()
	doc := tape.Tape{Assertions: []tape.Assertion{{Direct: true}}}
	for _, path := range []string{"/trailer", "/undeclared"} {
		doc.Assertions[0].HTTPGet = path
		result := assertions(context.Background(), doc, "", server.URL, "", nil, nil, nil)
		if len(result) != 1 || len(result[0].Failures) != 1 || result[0].Failures[0] != "could not read assertion response" {
			t.Fatal("trailer read failure was not safely reported")
		}
	}
	doc.Assertions[0].HTTPGet = "/plain"
	result := assertions(context.Background(), doc, "", server.URL, "", nil, nil, nil)
	if len(result) != 1 || len(result[0].Failures) != 1 || result[0].Failures[0] == "could not read assertion response" {
		t.Fatal("ordinary read failure lost its diagnostic")
	}
}

func TestDirectAssertionInformationalObserverIsConditionalAndBounded(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for range 101 {
			w.WriteHeader(http.StatusEarlyHints)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	doc := tape.Tape{Assertions: []tape.Assertion{{Direct: true, HTTPGet: "/", ExpectStatus: http.StatusNoContent}}}
	var sensitive signing.Sensitive
	registry := func() *signing.Sensitive { return &sensitive }
	result := assertions(context.Background(), doc, "", server.URL, "", nil, nil, registry)
	if len(result) != 1 || len(result[0].Failures) != 0 {
		t.Fatal("inactive registry changed informational response behavior")
	}
	sensitive.ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + strings.Repeat("ab", 16) + strings.Repeat("cd", 16)}})
	result = assertions(context.Background(), doc, "", server.URL, "", nil, nil, registry)
	if len(result) != 1 || len(result[0].Failures) == 0 {
		t.Fatal("active registry accepted too many informational responses")
	}
	large := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("X-Large", strings.Repeat("x", 1<<20))
		for range 11 {
			w.WriteHeader(http.StatusEarlyHints)
		}
		w.Header().Del("X-Large")
		w.WriteHeader(http.StatusNoContent)
	}))
	defer large.Close()
	result = assertions(context.Background(), doc, "", large.URL, "", nil, nil, registry)
	if len(result) != 1 || len(result[0].Failures) == 0 {
		t.Fatal("active registry accepted oversized informational headers")
	}
}
