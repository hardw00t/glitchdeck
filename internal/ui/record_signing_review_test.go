package ui

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/tape"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestSigningExportBlocksExactSecret(t *testing.T) {
	secret := "local-signing-" + strings.Repeat("z", 24)
	t.Setenv("STRIPE_WEBHOOK_SECRET", secret)
	p, recording, _ := signingReviewRecorder(t, "fresh", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/state" {
			fmt.Fprint(w, secret)
		}
	})
	sendSigningReviewRequest(p, "/stripe", "")
	if err := p.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	sendSigningReviewRequest(p, "/state", "")
	assertSigningExportBlocked(t, recording, secret)
}

func TestSigningExportBlocksIncomingDigestInWebSocket(t *testing.T) {
	digest := strings.Repeat("a7", 32)
	p, recording, _ := signingReviewRecorder(t, "preserve", func(w http.ResponseWriter, r *http.Request) {})
	sendSigningReviewRequest(p, "/stripe", "t=1,v1="+digest)
	if err := p.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	recording.rec.request(proxy.Record{Seq: p.Seq() + 1, WebSocket: true, Path: "/ws"})
	recording.rec.clientFrame(p.Seq()+1, []byte("echo:"+digest))
	assertSigningExportBlocked(t, recording, digest)
}

func TestSigningTelemetryOmitsRegisteredValues(t *testing.T) {
	digest := strings.Repeat("b8", 32)
	secret := "opaque-fixture-" + strings.Repeat("k", 24)
	t.Setenv("STRIPE_WEBHOOK_SECRET", secret)
	p, recording, bus := signingReviewRecorder(t, "fresh", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; marker="+digest)
	})
	sendSigningReviewRequest(p, "/stripe/"+digest+"?ref="+secret, "t=1,v1="+digest)
	if err := p.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	sendSigningReviewRequest(p, "/state?ref="+secret, "")
	recording.Stop()
	var originals, replays int
	for _, ev := range bus.History(100) {
		if bytes.Contains(ev.Data, []byte(digest)) || bytes.Contains(ev.Data, []byte(secret)) {
			t.Error("wire event exposed a registered value")
		}
		if ev.Type == "http_req" {
			if bytes.Contains(ev.Data, []byte(`"replay_index":0`)) {
				originals++
			} else {
				replays++
			}
		}
	}
	if originals < 2 || replays < 1 {
		t.Fatal("expected original and replay events")
	}
}

func TestSigningHTTPRecordingKeepsSigningForSSE(t *testing.T) {
	t.Setenv("STRIPE_WEBHOOK_SECRET", "local-signing-"+strings.Repeat("s", 24))
	for _, mode := range []string{"fresh", "preserve"} {
		t.Run(mode, func(t *testing.T) {
			p, recording, _ := signingReviewRecorder(t, mode, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				fmt.Fprint(w, "data: fixture\n\n")
			})
			sendSigningReviewRequest(p, "/stripe", "t=1,v1="+strings.Repeat("e3", 32))
			if err := p.Wait(t.Context()); err != nil {
				t.Fatal(err)
			}
			recording.Stop()
			doc, err := recording.Export("signed stream")
			if err != nil || len(doc.Script) != 1 || doc.Script[0].HTTP == nil || doc.Script[0].HTTP.Signing == nil {
				t.Fatal("signed SSE response converted the request to an unsigned step")
			}
			if mode == "preserve" && (!doc.Incomplete || !strings.Contains(doc.IncompleteReason, "preserved Stripe signature")) {
				t.Fatal("recorded preserve step cannot replay without a stored signature")
			}
		})
	}
}

func signingReviewRecorder(t *testing.T, mode string, handler http.HandlerFunc) (*proxy.Proxy, *Recording, *telemetry.Bus) {
	t.Helper()
	app := httptest.NewServer(handler)
	t.Cleanup(app.Close)
	u, err := proxy.ParseTarget(app.URL)
	if err != nil {
		t.Fatal(err)
	}
	bus := telemetry.New()
	p := proxy.New(u, fault.Config{Rules: []fault.Rule{{ID: "dup", Enabled: true, Match: fault.Match{PathPrefix: "/stripe"}, Fault: fault.Fault{Type: "dup-webhook", Params: map[string]any{
		"delay_ms": 0, "signing": map[string]any{"scheme": "stripe", "secret_env": "STRIPE_WEBHOOK_SECRET", "mode": mode},
	}}}}}, bus)
	t.Cleanup(p.Close)
	recording := NewRecorder()
	recording.Start(p)
	p.SetOptions(proxy.Options{AllowLoopbackEgress: true})
	return p, recording, bus
}

func sendSigningReviewRequest(p *proxy.Proxy, path, signature string) {
	r := httptest.NewRequest(http.MethodPost, path, nil)
	r.Host = "localhost"
	if signature != "" {
		r.Header.Set("Stripe-Signature", signature)
	}
	p.ServeHTTP(httptest.NewRecorder(), r)
}

func assertSigningExportBlocked(t *testing.T, recording *Recording, marker string) {
	t.Helper()
	recording.Stop()
	doc, err := recording.Export("test")
	if err != nil {
		t.Fatal("could not prepare capture for export")
	}
	for _, redact := range []bool{false, true} {
		out, err := tape.PrepareExport(doc, redact)
		if err != nil {
			if strings.Contains(err.Error(), marker) {
				t.Fatal("export error exposed signing material")
			}
			continue
		}
		var b bytes.Buffer
		if err := tape.Encode(&b, out); err != nil || !redact || strings.Contains(b.String(), marker) {
			t.Error("export did not block or redact exact signing material")
		}
	}
}
