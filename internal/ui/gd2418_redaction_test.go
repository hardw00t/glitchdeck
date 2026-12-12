package ui

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestGD2418CopySourceRecording(t *testing.T) {
	secret := "fake" + "-credential"
	password := "fake" + "-password"
	headers := http.Header{"X-Ms-Copy-Source": {"https://user:" + password + "@127.0.0.1/object?token=" + secret + "&keep=yes"}}
	var r recorder
	r.start(0, 0, fault.Config{})
	r.request(proxy.Record{Seq: 1, Method: "GET", Path: "/", Header: headers})
	r.shouldCaptureResponse(1)
	r.response(proxy.ResponseRecord{Seq: 1, Status: http.StatusOK, Header: headers})
	for side, h := range map[string]map[string]string{"request": r.entries[0].http.Headers, "response": r.entries[0].cassette.Response.Headers} {
		got := h["X-Ms-Copy-Source"]
		if strings.Contains(got, secret) || strings.Contains(got, password) || !strings.Contains(got, "keep=yes") {
			t.Errorf("%s header = %q", side, got)
		}
	}
}

func TestGD2418PublicationRejectsStaleRevisions(t *testing.T) {
	p := proxy.New(nil, fault.Config{}, nil)
	defer p.Close()
	c := control{p: p}
	registry := p.SigningSensitive()
	capture := new(signing.Sensitive)
	_, revision := registry.State()
	written, err := c.publishScreened(new(signing.Sensitive), 0, nil, 0, func() error {
		t.Error("published using a different registry")
		return nil
	})
	if err != nil || written {
		t.Fatalf("different registry accepted: written=%v err=%v", written, err)
	}
	_, captureRevision := capture.State()
	digest := strings.Repeat("a", 64)
	capture.ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + digest}})
	var output strings.Builder
	written, err = c.publishScreened(registry, revision, capture, captureRevision, func() error {
		_, err := output.WriteString("prepared output")
		return err
	})
	if err != nil || written || output.Len() != 0 {
		t.Fatalf("stale capture published: written=%v err=%v output=%q", written, err, output.String())
	}
	_, captureRevision = capture.State()
	registry.ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + digest}})
	written, err = c.publishScreened(registry, revision, capture, captureRevision, func() error {
		_, err := output.WriteString("prepared output")
		return err
	})
	if err != nil || written || output.Len() != 0 {
		t.Fatalf("stale registry published: written=%v err=%v output=%q", written, err, output.String())
	}
	_, revision = registry.State()
	written, err = c.publishScreened(registry, revision, capture, captureRevision, func() error {
		_, err := output.WriteString("safe output")
		return err
	})
	if err != nil || !written || output.String() != "safe output" {
		t.Fatalf("current output discarded: written=%v err=%v output=%q", written, err, output.String())
	}
}

func TestGD2418ExportRejectsReplacedCapture(t *testing.T) {
	p := proxy.New(nil, fault.Config{}, nil)
	defer p.Close()
	registry := p.SigningSensitive()
	_, revision := registry.State()
	oldCapture := new(signing.Sensitive)
	c := control{p: p, rec: &recorder{signingCapture: new(signing.Sensitive)}}
	written, err := c.publishExport(registry, revision, oldCapture, 0, oldCapture, false, func() error {
		t.Error("published output screened by the previous capture")
		return nil
	})
	if err != nil || written {
		t.Fatalf("replaced capture accepted: written=%v err=%v", written, err)
	}
}

func TestGD2418BufferedResponsesAreFlushed(t *testing.T) {
	bus := telemetry.New()
	p := proxy.New(nil, fault.Config{}, bus)
	defer p.Close()
	c := control{p: p, bus: bus, rec: &recorder{}}
	for name, handler := range map[string]http.HandlerFunc{"history": c.history, "export": c.export} {
		t.Run(name, func(t *testing.T) {
			w := httptest.NewRecorder()
			handler(w, httptest.NewRequest(http.MethodGet, "/", nil))
			if w.Code != http.StatusOK || !w.Flushed {
				t.Fatalf("status=%d flushed=%v body=%q", w.Code, w.Flushed, w.Body.String())
			}
		})
	}
}

func TestGD2418StaleEventsAreNotPublished(t *testing.T) {
	for _, stream := range []bool{false, true} {
		name, trigger := "history", 1
		if stream {
			name, trigger = "SSE", 2 // Subscribe filters history before the per-event screen.
		}
		t.Run(name, func(t *testing.T) {
			bus := telemetry.New()
			p := proxy.New(nil, fault.Config{}, bus)
			defer p.Close()
			c := control{p: p, bus: bus}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			digest := strings.Repeat("ab", 32)
			filtered := -1 // Publishing the fixture itself is not a handler read.
			bus.SetDataFilter(func(data json.RawMessage) json.RawMessage {
				filtered++
				if filtered == trigger {
					p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + digest}})
					cancel()
				}
				return data
			})
			bus.Publish("http_req", map[string]string{"path": "/" + digest})
			w := httptest.NewRecorder()
			r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/", nil)
			if stream {
				r.Header.Set("Last-Event-ID", "0")
				c.events(w, r)
				if !strings.Contains(w.Body.String(), ": connected") {
					t.Fatalf("SSE did not start: %s", w.Body.String())
				}
			} else {
				c.history(w, r)
				if w.Code != http.StatusConflict {
					t.Fatalf("stale history status: %d", w.Code)
				}
			}
			if filtered != trigger || strings.Contains(w.Body.String(), digest) {
				t.Fatalf("stale event published: filters=%d response=%s", filtered, w.Body.String())
			}
		})
	}
}
