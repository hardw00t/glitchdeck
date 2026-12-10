package proxy

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

const gd250IngressHeader = "X-Glitchdeck-Ingress-Token"
const gd250SigningEnv = "GD250_SIGNING_KEY"

func gd250Opaque(t *testing.T) string {
	t.Helper()
	var value [24]byte
	if _, err := rand.Read(value[:]); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(value[:])
}

func gd250Rules(modes ...string) []fault.Rule {
	mode, signingMode := "sequential", "fresh"
	if len(modes) != 0 {
		mode = modes[0]
	}
	if len(modes) > 1 {
		signingMode = modes[1]
	}
	params := map[string]any{"mode": mode, "delay_ms": 0, "replay_header": true,
		"signing": map[string]any{"scheme": "stripe", "secret_env": gd250SigningEnv}}
	if signingMode != "" {
		params["signing"].(map[string]any)["mode"] = signingMode
	}
	return []fault.Rule{{ID: "delivery", Enabled: true, Fault: fault.Fault{Type: "dup-webhook", Params: params}}}
}

type gd250Listener struct {
	net.Listener
	addr net.Addr
}

func (l gd250Listener) Addr() net.Addr { return l.addr }

func bindGD250Loopback(t *testing.T, p *Proxy) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	if _, err := p.PrepareServe(listener); err != nil {
		t.Fatal(err)
	}
}

func TestGD250UnknownBindDropsCopyAndStripsIngress(t *testing.T) {
	t.Setenv(gd250SigningEnv, gd250Opaque(t))
	token := gd250Opaque(t)
	bus := telemetry.New()
	p := New(nil, fault.Config{Rules: gd250Rules()}, bus)
	defer p.Close()
	requests := make(chan http.Header, 2)
	p.SetOptions(Options{CassetteUpstream: func(r *http.Request) (*http.Response, error) {
		requests <- r.Header.Clone()
		return &http.Response{StatusCode: 204, Body: http.NoBody}, nil
	}})
	var recorded Record
	p.OnRequest = func(r Record) { recorded = r }
	r := webhookRequest("/", "payload")
	r.Header.Set(gd250IngressHeader, token)
	w := httptest.NewRecorder()
	p.ServeHTTP(w, r)
	settleReplays(t, p)
	if w.Code != 204 || len(requests) != 1 {
		t.Errorf("original status=%d, upstream deliveries=%d; expected only the original", w.Code, len(requests))
	}
	if h := <-requests; h.Get(gd250IngressHeader) != "" || recorded.Header.Get(gd250IngressHeader) != "" {
		t.Error("ingress header reached cassette or recorder")
	}
	stats := p.Stats()["delivery"].Replays
	if stats == nil || stats.Sent != 0 || stats.Outcomes["signing_ingress_unauthenticated"] != 1 || len(stats.MissingSigningEnv) != 0 {
		t.Errorf("unexpected replay result: %+v", stats)
	}
	var skipped bool
	for _, e := range bus.History(0) {
		if bytes.Contains(e.Data, []byte(token)) || bytes.Contains(bytes.ToLower(e.Data), []byte(strings.ToLower(gd250IngressHeader))) {
			t.Error("ingress header reached telemetry")
		}
		skipped = skipped || e.Type == "http_req" && bytes.Contains(e.Data, []byte(`"outcome":"signing_ingress_unauthenticated"`))
	}
	if !skipped {
		t.Error("missing ingress skip event")
	}
}

func TestGD250ReverseDropsForwardingAndIngressHeaders(t *testing.T) {
	for _, replay := range []bool{false, true} {
		calls := make(chan string, 2)
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			for _, h := range []string{"Forwarded", "X-Forwarded-For", gd250IngressHeader} {
				if len(r.Header.Values(h))+len(r.Trailer.Values(h)) != 0 {
					t.Errorf("reverse delivery included %s", h)
				}
			}
			if r.Trailer.Get("X-Control") != "kept" {
				t.Error("ordinary trailer was lost")
			}
			calls <- r.Header.Get("X-Glitchdeck-Replay")
			w.WriteHeader(204)
		}))
		target, err := ParseTarget(up.URL)
		if err != nil {
			t.Fatal(err)
		}
		cfg := fault.Config{}
		if replay {
			cfg.Rules = gd250Rules("sequential", "preserve")
		}
		p := New(target, cfg, nil)
		p.SetOptions(Options{AllowLoopbackEgress: true})
		front := httptest.NewServer(p)
		r, err := http.NewRequest(http.MethodPost, front.URL, strings.NewReader("event"))
		if err != nil {
			t.Fatal(err)
		}
		r.ContentLength = -1
		r.Trailer = http.Header{"Forwarded": {"late"}, "X-Forwarded-For": {"late"}, gd250IngressHeader: {gd250Opaque(t)}, "X-Control": {"kept"}}
		r.Header = http.Header{"Forwarded": {"first", "second"}, "X-Forwarded-For": {"first", "second"}, gd250IngressHeader: {gd250Opaque(t)}}
		res, err := front.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		settleReplays(t, p)
		want := 1
		if replay {
			want++
		}
		if res.StatusCode != 204 || len(calls) != want {
			t.Errorf("replay=%t: status=%d, upstream deliveries=%d, want %d", replay, res.StatusCode, len(calls), want)
		}
		front.Close()
		p.Close()
		up.Close()
	}
}
