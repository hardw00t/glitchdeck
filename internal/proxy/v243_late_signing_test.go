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

func TestObserveInformationalResponseSigning(t *testing.T) {
	for _, replay := range []bool{false, true} {
		digest := strings.Repeat("a", 32) + strings.Repeat("b", 32)
		app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !replay || r.Header.Get("X-Glitchdeck-Replay") == "1" {
				w.Header().Set("Stripe-Signature", "v1="+digest)
				w.WriteHeader(http.StatusEarlyHints)
				w.Header().Del("Stripe-Signature")
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		target, _ := url.Parse(app.URL)
		p := New(target, fault.Config{}, nil)
		req := httptest.NewRequest(http.MethodPost, "/", nil)
		req.Host = "localhost"
		if replay {
			p.SetOptions(Options{AllowLoopbackEgress: true})
			p.SetConfig(fault.Config{Rules: []fault.Rule{{ID: "delivery", Enabled: true, Fault: fault.Fault{
				Type: "dup-webhook", Params: map[string]any{"replay_header": true, "delay_ms": 0},
			}}}})
		}
		p.ServeHTTP(httptest.NewRecorder(), req)
		if p.Wait(t.Context()) != nil {
			t.Fatal("proxy did not finish the exchange")
		}
		if !p.SigningSensitive().Matches(digest) {
			t.Errorf("informational signature was not observed (replay=%t)", replay)
		}
		p.Close()
		app.Close()
	}
}

func TestIncompleteReplayTrailersWithholdRetainedPath(t *testing.T) {
	known := strings.Repeat("a", 32) + strings.Repeat("b", 32)
	unseen := strings.Repeat("c", 32) + strings.Repeat("d", 32)
	for _, active := range []bool{false, true} {
		target, _ := url.Parse("http://localhost")
		bus := telemetry.New()
		p := New(target, fault.Config{}, bus)
		body := strings.NewReader(strings.Repeat("x", maxBody) + "y")
		p.SetOptions(Options{CassetteUpstream: func(*http.Request) (*http.Response, error) {
			return &http.Response{StatusCode: 200, Body: io.NopCloser(body), ContentLength: -1, Trailer: http.Header{"Stripe-Signature": nil}}, nil
		}})
		req := httptest.NewRequest(http.MethodPost, "/"+unseen, nil)
		req.Host = "localhost"
		p.sendReplay(t.Context(), req, nil, 1, 0, &fault.Rule{ID: "delivery"}, nil, 1, nil, "", 0)
		if active {
			p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + known}})
		}
		events := bus.History(0)
		if body.Len() != 1 || len(events) != 1 || bytes.Contains(events[0].Data, []byte(unseen)) == active {
			t.Errorf("wrong bounded replay evidence (active=%t)", active)
		}
		p.Close()
	}
}

func TestWebSocketPreviewOmitsAmbiguousPercentEncoding(t *testing.T) {
	bus := telemetry.New()
	p := New(nil, fault.Config{}, bus)
	t.Cleanup(p.Close)
	for _, body := range []string{"malformed=%zz", `"\u0025zz"`} {
		pumpPreviewFrame(t, p, previewFrame(t, body))
	}
	digest := strings.Repeat("e", 32) + strings.Repeat("f", 32)
	p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + digest}})
	for _, body := range []string{"malformed=%zz", `"\u0025zz"`, "valid=%20"} {
		pumpPreviewFrame(t, p, previewFrame(t, body))
	}
	events := bus.History(0)
	if len(events) != 5 {
		t.Fatal("missing frame history")
	}
	for i, event := range events {
		var row struct{ Preview string }
		want := ""
		if i == 4 {
			want = "valid=%20"
		}
		if json.Unmarshal(event.Data, &row) != nil || row.Preview != want {
			t.Errorf("incorrect percent screening for frame %d", i)
		}
	}
}

func TestOversizedWebSocketPreviewSkipsJSONScanning(t *testing.T) {
	p := New(nil, fault.Config{}, nil)
	t.Cleanup(p.Close)
	digest := strings.Repeat("e", 32) + strings.Repeat("f", 32)
	p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + digest}})
	body := `[` + strings.Repeat(`"\u0061",`, 100) + `"end"]`
	jsonWire := previewFrame(t, body)
	plainWire := previewFrame(t, strings.Repeat("x", len(body)))
	plain := testing.AllocsPerRun(3, func() { pumpPreviewFrame(t, p, plainWire) })
	if scanned := testing.AllocsPerRun(3, func() { pumpPreviewFrame(t, p, jsonWire) }); scanned > plain+2 {
		t.Fatal("oversized JSON incurred preview scan allocations")
	}
}

func previewFrame(t *testing.T, body string) []byte {
	t.Helper()
	var wire bytes.Buffer
	if err := wsframe.Write(&wire, wsframe.Frame{Fin: true, Opcode: 1, Payload: []byte(body)}, false); err != nil {
		t.Fatal("could not encode frame")
	}
	return wire.Bytes()
}

type previewDiscardConn struct{ net.Conn }

func (previewDiscardConn) Write(b []byte) (int, error) { return len(b), nil }

func pumpPreviewFrame(t *testing.T, p *Proxy, wire []byte) {
	t.Helper()
	p.pump(t.Context(), bytes.NewReader(wire), &wsWriter{conn: previewDiscardConn{}}, false, "s2c", 0, fault.Query{Seq: 1}, func(string) {}, func() {}, func(string, string, error) {
		t.Error("unexpected frame error")
	})
}

func TestInspectorHeaderClipDoesNotHideCompleteNeighbor(t *testing.T) {
	bus := telemetry.New()
	p, _ := previewTestProxy(t, bus)
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.Host = "localhost"
	request.Header.Set("Accept", strings.Repeat("a", 257))
	contentType := "text/plain; note=" + strings.Repeat("b", 239)
	request.Header.Set("Content-Type", contentType)
	p.ServeHTTP(httptest.NewRecorder(), request)
	digest := strings.Repeat("c", 32) + strings.Repeat("d", 32)
	p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + digest}})
	var row struct {
		Headers map[string]string `json:"request_headers"`
	}
	if events := bus.History(0); len(events) != 1 || json.Unmarshal(events[0].Data, &row) != nil || row.Headers["Accept"] != "" || row.Headers["Content-Type"] != contentType {
		t.Fatal("history did not distinguish clipped and complete headers")
	}
}
