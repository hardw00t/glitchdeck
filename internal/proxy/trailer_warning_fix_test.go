package proxy

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestIncompleteRequestTrailersWithholdProtectedMetadata(t *testing.T) {
	secret := strings.Repeat("a", 32) + strings.Repeat("b", 32)
	target, _ := url.Parse("http://localhost")
	for _, configured := range []bool{false, true} {
		bus := telemetry.New()
		cfg := fault.Config{Rules: []fault.Rule{{ID: "limit", Enabled: true, Fault: fault.Fault{Type: "rate-limit"}}}}
		p := New(target, cfg, bus)
		p.SetOptions(Options{SigningEnabled: configured})
		var record Record
		p.OnRequest = func(r Record) { record = r }
		p.ShouldCaptureBody = func(uint64) bool { return false }
		req := webhookRequest("/"+secret, "payload")
		req.Trailer = http.Header{"Stripe-Signature": nil}
		p.ServeHTTP(httptest.NewRecorder(), req)
		if !configured {
			p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + strings.Repeat("c", 32) + strings.Repeat("d", 32)}})
		}
		events := bus.History(0)
		if len(events) != 1 || events[0].Type != "http_req" {
			t.Fatal("missing rate-limited request event")
		}
		for _, event := range events {
			var fields map[string]any
			if json.Unmarshal(event.Data, &fields) != nil {
				t.Fatal("invalid event")
			}
			if fields["path"] != "[redacted]" || fields["body_snippet"] != nil {
				t.Fatal("incomplete request metadata was published")
			}
		}
		if configured && (!record.UnrecordableBody || record.Path != "") {
			t.Fatal("incomplete request record was published")
		}
		if !record.RequestTrailersIncomplete {
			t.Fatal("incomplete request trailer state was lost")
		}
		p.Close()
	}
	for _, configured := range []bool{false, true} {
		bus := telemetry.New()
		p := New(target, fault.Config{Rules: []fault.Rule{{ID: "limit", Enabled: true, Fault: fault.Fault{Type: "rate-limit"}}}}, bus)
		p.SetOptions(Options{SigningEnabled: configured})
		req := webhookRequest("/"+secret+"/Call", "payload")
		req.Proto, req.ProtoMajor, req.ProtoMinor = "HTTP/2.0", 2, 0
		req.Header.Set("Content-Type", "application/grpc")
		req.Trailer = http.Header{"Stripe-Signature": nil}
		p.ServeHTTP(httptest.NewRecorder(), req)
		if !configured {
			p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + strings.Repeat("c", 32) + strings.Repeat("d", 32)}})
		}
		found := false
		for _, event := range bus.History(0) {
			if event.Type == "grpc_call" {
				found = true
				var fields map[string]any
				if json.Unmarshal(event.Data, &fields) != nil || fields["service"] != nil || fields["method"] != nil || fields["rule_id"] != nil {
					t.Fatal("incomplete gRPC request metadata was published")
				}
			}
		}
		if !found {
			t.Fatal("missing gRPC event")
		}
		p.Close()
	}
}

func TestTimeoutRetryIncompleteOriginalWithholdsCopyPathAndSnippet(t *testing.T) {
	secret := strings.Repeat("e", 32) + strings.Repeat("f", 32)
	target, _ := url.Parse("http://localhost")
	bus := telemetry.New()
	cfg := fault.Config{Rules: []fault.Rule{{ID: "delivery", Enabled: true, Fault: fault.Fault{Type: "dup-webhook", Params: map[string]any{"mode": "timeout_retry", "count": 2, "delay_ms": 0}}}}}
	p := New(target, cfg, bus)
	defer p.Close()
	var calls atomic.Int32
	p.SetOptions(Options{CassetteUpstream: func(*http.Request) (*http.Response, error) {
		if calls.Add(1) > 1 {
			return &http.Response{StatusCode: 200, Header: make(http.Header), Body: http.NoBody}, nil
		}
		return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(strings.Repeat("x", maxBody+1))), ContentLength: -1, Trailer: http.Header{"Stripe-Signature": nil}}, nil
	}})
	req := webhookRequest("/"+secret, "payload")
	req.Header.Set("Content-Type", "text/plain")
	p.ServeHTTP(httptest.NewRecorder(), req)
	if p.Wait(t.Context()) != nil {
		t.Fatal("request did not finish")
	}
	p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + strings.Repeat("1", 32) + strings.Repeat("2", 32)}})
	count := 0
	for _, event := range bus.History(0) {
		if event.Type != "http_req" {
			continue
		}
		var fields map[string]any
		if json.Unmarshal(event.Data, &fields) != nil {
			t.Fatal("invalid event")
		}
		if fields["path"] != "[redacted]" || fields["body_snippet"] != nil {
			t.Fatal("incomplete original metadata was published")
		}
		count++
	}
	if count != 2 {
		t.Fatal("missing original or retry")
	}
}

func TestSSEWarningScreensLateTrailerObservation(t *testing.T) {
	secret := strings.Repeat("a", 32) + strings.Repeat("b", 32)
	p := New(nil, fault.Config{}, nil)
	defer p.Close()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal("pipe failed")
	}
	defer reader.Close()
	old := os.Stderr
	os.Stderr = writer
	defer func() { os.Stderr = old }()
	_, warn := p.deferUnsupportedSSE(0, &fault.Rule{ID: secret}, secret, secret)
	p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + secret}})
	warn(false)
	_ = writer.Close()
	output, err := io.ReadAll(reader)
	if err != nil || strings.Contains(string(output), secret) || !strings.Contains(string(output), "SSE fault skipped") {
		t.Fatal("late trailer observation was not applied to warning")
	}
}
