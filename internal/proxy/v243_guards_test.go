package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
	"github.com/hardw00t/glitchdeck/internal/wsframe"
)

func TestWebSocketPreviewScreensPassiveAndLateObservations(t *testing.T) {
	bus := telemetry.New()
	p := New(nil, fault.Config{}, bus)
	defer p.Close()
	digest := strings.Repeat("a", 32) + strings.Repeat("b", 32)
	emit := func(payload string) {
		t.Helper()
		var wire bytes.Buffer
		if err := wsframe.Write(&wire, wsframe.Frame{Fin: true, Opcode: 1, Payload: []byte(payload)}, false); err != nil {
			t.Fatal("could not encode text frame")
		}
		out, peer := net.Pipe()
		defer peer.Close()
		defer out.Close()
		go func() { _, _ = io.Copy(io.Discard, peer) }()
		p.pump(t.Context(), &wire, &wsWriter{conn: out}, false, "s2c", 0, fault.Query{Seq: 1}, func(string) {}, func() {}, func(string, string, error) {
			t.Error("unexpected frame error")
		})
	}
	text := `"\"\\u0061` + digest[1:] + `\""`
	emit(text)
	p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + digest}})
	emit(text)
	emit("ordinary")
	events := bus.History(0)
	if len(events) != 3 {
		t.Fatal("missing frame history")
	}
	for i, event := range events {
		var row struct{ Preview string }
		if json.Unmarshal(event.Data, &row) != nil || (i < 2 && row.Preview != "") || (i == 2 && row.Preview != "ordinary") {
			t.Errorf("wrong history preview for frame %d", i+1)
		}
	}
}

func TestHistoryOmitsMalformedURIWithRegisteredMaterial(t *testing.T) {
	bus := telemetry.New()
	p := New(nil, fault.Config{}, bus)
	defer p.Close()
	digest := strings.Repeat("a", 32) + strings.Repeat("b", 32)
	for _, uri := range []string{"/hooks?bad=%zz&value=%61" + digest[1:], "/hooks?bad=%zz", "/hooks?normal=ok"} {
		p.publish(0, "http_req", map[string]any{"path": uri})
	}
	p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v0=" + digest}})
	events := bus.History(0)
	if len(events) != 3 {
		t.Fatal("missing request history")
	}
	for i, want := range []string{"[redacted]", "[redacted]", "/hooks?normal=ok"} {
		var row struct{ Path string }
		if json.Unmarshal(events[i].Data, &row) != nil || row.Path != want {
			t.Errorf("wrong URI screening for request %d", i+1)
		}
	}
}

func TestProxyObservesUpstreamSignatureHeadersAndTrailers(t *testing.T) {
	for _, trailer := range []bool{false, true} {
		digest := strings.Repeat("a", 32) + strings.Repeat("b", 32)
		app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if trailer {
				w.Header().Set("Trailer", "Stripe-Signature")
				w.WriteHeader(http.StatusOK)
				w.(http.Flusher).Flush()
			}
			w.Header().Set("Stripe-Signature", "v1="+digest)
			_, _ = io.WriteString(w, "response")
		}))
		target, _ := url.Parse(app.URL)
		bus := telemetry.New()
		p := New(target, fault.Config{}, bus)
		req := httptest.NewRequest(http.MethodGet, "/"+digest, nil)
		req.Host = "localhost"
		p.ServeHTTP(httptest.NewRecorder(), req)
		if !p.SigningSensitive().Matches(digest) || len(bus.History(0)) != 1 || bytes.Contains(bus.History(0)[0].Data, []byte(digest)) {
			t.Errorf("signature not observed before publication (trailer=%t)", trailer)
		}
		p.Close()
		app.Close()
	}
}

func TestInspectorHeadersScreenBeforeClippingAndOnHistoryRead(t *testing.T) {
	bus := telemetry.New()
	p, _ := previewTestProxy(t, bus)
	digest := strings.Repeat("a", 32) + strings.Repeat("b", 32)
	for i := range 2 {
		if i == 1 {
			p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + digest}})
		}
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.Host = "localhost"
		req.Header.Set("Accept", strings.Repeat("x", 193)+digest)
		p.ServeHTTP(httptest.NewRecorder(), req)
	}
	events := bus.History(0)
	if len(events) != 2 {
		t.Fatal("missing request history")
	}
	for i, event := range events {
		if bytes.Contains(event.Data, []byte(digest[:63])) {
			t.Errorf("header clip retained a digest prefix for request %d", i+1)
		}
	}
}
