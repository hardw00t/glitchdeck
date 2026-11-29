package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestInspectorHeadersScreenDecodedMIMEParameters(t *testing.T) {
	digest := strings.Repeat("a", 32) + strings.Repeat("b", 32)
	for _, encoded := range []string{
		`note="` + digest[:32] + `\` + digest[32:] + `"`,
		"note*0*=utf-8''" + digest[:32] + "; note*1*=" + digest[32:],
	} {
		bus := telemetry.New()
		p, endpoint := previewTestProxy(t, bus)
		contentType := "text/plain; " + encoded
		publishTestUpload(t, p, endpoint, contentType, "ordinary")
		p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + digest}})
		events := bus.History(0)
		if len(events) != 1 || bytes.Contains(events[0].Data, []byte("Content-Type")) {
			t.Fatal("history failed to screen encoded MIME parameter")
		}
		_, live, stop := bus.Subscribe()
		defer stop()
		publishTestUpload(t, p, endpoint, contentType, "ordinary")
		select {
		case event := <-live:
			if event.Type != "http_req" || bytes.Contains(event.Data, []byte("Content-Type")) {
				t.Fatal("live event failed to screen encoded MIME parameter")
			}
		default:
			t.Fatal("missing live event")
		}
	}
}

func TestIncomingSignatureTrailerIsObservedBeforeRecording(t *testing.T) {
	digest := strings.Repeat("c", 32) + strings.Repeat("d", 32)
	for _, kind := range []string{"stream", "buffered", "rate-limit"} {
		t.Run(kind, func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.Copy(io.Discard, r.Body)
				w.WriteHeader(http.StatusNoContent)
			}))
			defer upstream.Close()
			target, _ := url.Parse(upstream.URL)
			cfg := fault.Config{}
			switch kind {
			case "buffered":
				cfg.Rules = []fault.Rule{{ID: "delivery", Enabled: true, Fault: fault.Fault{Type: "dup-webhook", Params: map[string]any{"count": 2}}}}
			case "rate-limit":
				cfg.Rules = []fault.Rule{{ID: "limit", Enabled: true, Fault: fault.Fault{Type: "rate-limit"}}}
			}
			bus := telemetry.New()
			p := New(target, cfg, bus)
			p.SetOptions(Options{AllowLoopbackEgress: true})
			defer p.Close()
			observed := false
			p.OnRequest = func(Record) { observed = p.SigningSensitive().Matches(digest) }
			server := httptest.NewServer(p)
			defer server.Close()
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+"/", strings.NewReader(digest))
			req.ContentLength = -1
			req.Trailer = http.Header{"Stripe-Signature": {"v1=" + digest}}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal("request failed")
			}
			resp.Body.Close()
			if p.Wait(t.Context()) != nil || !observed {
				t.Fatal("signature trailer not registered before recording")
			}
			for _, event := range bus.History(0) {
				if bytes.Contains(event.Data, []byte(digest)) {
					t.Fatal("publication exposed trailer signature material")
				}
			}
		})
	}
}

func TestTimeoutOriginalIncompleteTrailersWithholdHistoryPath(t *testing.T) {
	known := strings.Repeat("e", 32) + strings.Repeat("f", 32)
	unseen := strings.Repeat("1", 32) + strings.Repeat("2", 32)
	target, _ := url.Parse("http://localhost")
	bus := telemetry.New()
	cfg := fault.Config{Rules: []fault.Rule{{ID: "delivery", Enabled: true, Fault: fault.Fault{Type: "dup-webhook", Params: map[string]any{"mode": "timeout_retry", "count": 2, "delay_ms": 0}}}}}
	p := New(target, cfg, bus)
	defer p.Close()
	p.SetOptions(Options{CassetteUpstream: func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(strings.Repeat("x", maxBody+1))), ContentLength: -1, Trailer: http.Header{"Stripe-Signature": nil}}, nil
	}})
	req := httptest.NewRequest(http.MethodPost, "/"+unseen, strings.NewReader("body"))
	req.Host = "localhost"
	p.ServeHTTP(httptest.NewRecorder(), req)
	if p.Wait(t.Context()) != nil {
		t.Fatal("request did not finish")
	}
	p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + known}})
	found := false
	for _, event := range bus.History(0) {
		var fields map[string]any
		if json.Unmarshal(event.Data, &fields) == nil && fields["replay_index"] == float64(0) {
			found = true
			if bytes.Contains(event.Data, []byte(unseen)) {
				t.Fatal("original exposed incomplete trailer path")
			}
		}
	}
	if !found {
		t.Fatal("missing original event")
	}
	for _, kind := range []string{"canceled", "invalid_signing", "denied", "incomplete_copy"} {
		t.Run(kind, func(t *testing.T) {
			bus := telemetry.New()
			p := New(target, fault.Config{}, bus)
			defer p.Close()
			p.SetOptions(Options{SigningEnabled: true, CassetteUpstream: func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(strings.Repeat("x", maxBody+1))), ContentLength: -1, Trailer: http.Header{"Stripe-Signature": nil}}, nil
			}})
			rule := &fault.Rule{ID: unseen, Fault: fault.Fault{Type: "dup-webhook"}}
			req := httptest.NewRequest(http.MethodPost, "/"+unseen, nil)
			req.Host = unseen
			ctx := context.WithValue(t.Context(), originalTrailerMetadataKey{}, uint32(previewMetadataReplayTrailersIncomplete|previewMetadataProtected))
			switch kind {
			case "canceled":
				release := p.timeoutReplays(req, nil, 1, 0, rule, map[string]any{"count": 2})
				release(false, "timeout", 200, previewMetadataReplayTrailersIncomplete|previewMetadataProtected)
				if p.Wait(t.Context()) != nil {
					t.Fatal("retry did not finish")
				}
			case "invalid_signing":
				p.sendReplay(ctx, req, nil, 1, 0, rule, map[string]any{"mode": "timeout_retry", "signing": "invalid"}, 1, nil, "timeout", 200)
			case "denied":
				p.SetOptions(Options{SigningEnabled: true})
				p.sendReplay(ctx, req, nil, 1, 0, rule, map[string]any{"mode": "timeout_retry"}, 1, nil, "timeout", 200)
			case "incomplete_copy":
				p.sendReplay(t.Context(), req, nil, 1, 0, rule, nil, 1, nil, "", 0)
			}
			events := bus.History(0)
			if len(events) != 1 || bytes.Contains(events[0].Data, []byte(unseen)) {
				t.Fatal("retry exposed incomplete trailer metadata")
			}
		})
	}
}

func TestWarningsScreenSensitiveRuleIDs(t *testing.T) {
	digest := strings.Repeat("3", 32) + strings.Repeat("4", 32)
	p := New(nil, fault.Config{}, nil)
	defer p.Close()
	p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + digest}})
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal("pipe failed")
	}
	defer reader.Close()
	old := os.Stderr
	os.Stderr = writer
	defer func() { os.Stderr = old; writer.Close() }()
	p.replayCapacity(0, 1, &fault.Rule{ID: digest, Fault: fault.Fault{Type: "dup-webhook"}}, "concurrent", 1, 1, "", 0)
	p.skipUnsupportedSSE(0, &fault.Rule{ID: digest}, "br", "br")
	writer.Close()
	warnings, err := io.ReadAll(reader)
	if err != nil || bytes.Contains(warnings, []byte(digest)) || !bytes.Contains(warnings, []byte("webhook replay capacity")) || !bytes.Contains(warnings, []byte("SSE fault skipped")) {
		t.Fatal("warnings failed to screen rule ID")
	}
}
