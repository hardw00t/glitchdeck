package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func gd250Verifier(t *testing.T, value string) *signing.IngressToken {
	t.Helper()
	const env = "GD250_INGRESS_KEY"
	t.Setenv(env, value)
	verifier, err := signing.LoadIngressToken(env)
	if err != nil {
		t.Fatal(err)
	}
	return verifier
}

func gd250Bind(t *testing.T, bind string) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp4", bind)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func gd250Start(t *testing.T, p *Proxy, bind string) string {
	t.Helper()
	l := gd250Bind(t, bind)
	serve, err := p.PrepareServe(l)
	if err != nil {
		t.Fatal(err)
	}
	go serve()
	t.Cleanup(p.Close)
	_, port, err := net.SplitHostPort(l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return "http://127.0.0.1:" + port
}

func TestGD250BindPolicy(t *testing.T) {
	for _, tc := range []struct {
		ip       string
		loopback bool
	}{
		{"127.0.0.2", true}, {"::1", true}, {"::ffff:127.0.0.2", true},
		{"0.0.0.0", false}, {"::", false}, {"192.0.2.10", false}, {"2001:db8::10", false},
	} {
		t.Run(tc.ip, func(t *testing.T) {
			p := New(nil, fault.Config{Rules: gd250Rules("sequential", "")}, nil)
			defer p.Close()
			l := gd250Listener{gd250Bind(t, "127.0.0.1:0"), &net.TCPAddr{IP: net.ParseIP(tc.ip)}}
			if _, err := p.PrepareServe(l); (err == nil) != tc.loopback {
				t.Fatalf("bind policy: %v", err)
			}
		})
	}
	secret := gd250Opaque(t)
	t.Setenv(gd250SigningEnv, secret)
	valid := gd250Verifier(t, gd250Opaque(t))
	same := gd250Verifier(t, secret)
	for _, tc := range []struct {
		name, bind, signingMode string
		opts                    Options
		timeline, disabled      bool
		problem                 string
	}{
		{name: "wildcard", bind: ":0", problem: "shared listener"},
		{name: "disabled", bind: ":0", disabled: true, problem: "shared listener"},
		{name: "scheduled", bind: ":0", timeline: true, problem: "shared listener"},
		{name: "same secret", bind: ":0", opts: Options{IngressToken: same}, problem: "must differ"},
		{name: "insecure authenticated", bind: "127.0.0.1:0", opts: Options{IngressToken: valid, InsecureUpstream: true}, problem: "TLS verification"},
		{name: "insecure without token", bind: "127.0.0.1:0", opts: Options{InsecureUpstream: true}, problem: "TLS verification"},
		{name: "preserve", bind: ":0", signingMode: "preserve", opts: Options{InsecureUpstream: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rules := gd250Rules("sequential", tc.signingMode)
			rules[0].Enabled = !tc.disabled
			cfg := fault.Config{Rules: rules}
			var scheduled [][]fault.Rule
			if tc.timeline {
				cfg.Rules = nil
				scheduled = [][]fault.Rule{rules}
			}
			p := New(nil, cfg, nil)
			defer p.Close()
			p.SetOptions(tc.opts)
			l := gd250Bind(t, tc.bind)
			var err error
			if tc.timeline || tc.problem == "" {
				_, err = p.PrepareServe(l, scheduled...)
			} else {
				err = p.Serve(l)
			}
			if tc.problem == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.problem) || strings.Contains(err.Error(), secret) {
				t.Fatal("unsafe bind was not rejected with the expected fixed diagnostic")
			}
		})
	}
}

func TestGD250RejectedConfigLeavesProxyState(t *testing.T) {
	for _, insecure := range []bool{false, true} {
		t.Run(map[bool]string{false: "shared", true: "insecure"}[insecure], func(t *testing.T) {
			old := fault.Config{Seed: 19, Rules: gd250Rules("sequential", "preserve")}
			p := New(nil, old, nil)
			defer p.Close()
			p.SetOptions(Options{InsecureUpstream: insecure})
			bind := ":0"
			if insecure {
				bind = "127.0.0.1:0"
			}
			if _, err := p.PrepareServe(gd250Bind(t, bind)); err != nil {
				t.Fatal(err)
			}
			p.SetSeq(6)
			generation := p.generation
			old = p.Config()
			if _, err := p.SetConfigAt(fault.Config{Seed: 31, Rules: gd250Rules()}); err == nil {
				t.Fatal("replacement accepted")
			}
			if !reflect.DeepEqual(old, p.Config()) || p.Seq() != 6 || p.generation != generation {
				t.Fatal("rejection mutated live state")
			}
		})
	}
}

func TestGD250SharedIngressOverHTTP(t *testing.T) {
	secret, token := gd250Opaque(t), gd250Opaque(t)
	t.Setenv(gd250SigningEnv, secret)
	verifier := gd250Verifier(t, token)
	for _, tc := range []struct {
		mode, bind string
		h2         bool
	}{
		{"sequential", ":0", false}, {"concurrent", ":0", true},
		{"timeout_retry", ":0", false}, {"sequential", "127.0.0.1:0", false},
	} {
		t.Run(tc.mode+"/"+tc.bind, func(t *testing.T) {
			bus := telemetry.New()
			p := New(nil, fault.Config{Rules: gd250Rules(tc.mode, "")}, bus)
			var originals, copies, recorded atomic.Int32
			p.OnRequest = func(in Record) {
				if len(in.Header.Values(gd250IngressHeader)) != 0 || in.HasTrailers {
					t.Error("ingress material reached recorder")
				}
				recorded.Add(1)
			}
			p.SetOptions(Options{IngressToken: verifier, CassetteUpstream: func(r *http.Request) (*http.Response, error) {
				_, _ = io.Copy(io.Discard, r.Body)
				if len(r.Header.Values(gd250IngressHeader))+len(r.Trailer.Values(gd250IngressHeader)) != 0 {
					t.Error("ingress material reached cassette")
				}
				if r.Header.Get("X-Glitchdeck-Replay") == "" {
					originals.Add(1)
					if r.Header.Get("Stripe-Signature") != "original" {
						t.Error("original signature was modified")
					}
				} else {
					copies.Add(1)
					if _, ok := verifyStripeDelivery(r.Header.Get("Stripe-Signature"), secret, "body", time.Now().Unix()); !ok {
						t.Error("copy did not carry a valid signature")
					}
				}
				return &http.Response{StatusCode: 204, Body: http.NoBody}, nil
			}})
			endpoint := gd250Start(t, p, tc.bind)
			transport := new(http.Transport)
			if tc.h2 {
				transport.Protocols = H2CProtocols()
			}
			defer transport.CloseIdleConnections()
			client := http.Client{Transport: transport, Timeout: 4 * time.Second}
			for _, pair := range []struct {
				name    string
				headers []string
				trailer bool
			}{
				{name: "missing"}, {name: "wrong", headers: []string{gd250Opaque(t)}},
				{name: "duplicate", headers: []string{token, token}}, {name: "joined", headers: []string{token + "," + token}},
				{name: "trailer-only", trailer: true}, {name: "correct", headers: []string{token}},
			} {
				r, err := http.NewRequest(http.MethodPost, endpoint+"/webhook", strings.NewReader("body"))
				if err != nil {
					t.Fatal(err)
				}
				r.Header.Set("Stripe-Signature", "original")
				for _, v := range pair.headers {
					r.Header.Add(gd250IngressHeader, v)
				}
				if pair.trailer {
					r.ContentLength = -1
					r.Trailer = http.Header{gd250IngressHeader: {token}}
				}
				res, err := client.Do(r)
				if err != nil {
					t.Fatal(pair.name, err)
				}
				_, _ = io.Copy(io.Discard, res.Body)
				res.Body.Close()
				want := 204
				if tc.mode == "timeout_retry" {
					want = 504
				}
				if res.StatusCode != want || (res.ProtoMajor == 2) != tc.h2 {
					t.Fatalf("%s: original status=%d protocol=%s", pair.name, res.StatusCode, res.Proto)
				}
				settleReplays(t, p)
				wantCopies := int32(0)
				if pair.name == "correct" {
					wantCopies = 1
				}
				if copies.Load() != wantCopies {
					t.Fatalf("%s: %d copies, want %d", pair.name, copies.Load(), wantCopies)
				}
			}
			stats := p.AppliedFaults()
			if originals.Load() != 6 || recorded.Load() != 6 || len(stats) != 1 || stats[0].Count != 1 || stats[0].Replays.Sent != 1 || stats[0].Replays.Outcomes["signing_ingress_unauthenticated"] != 5 || len(stats[0].Replays.MissingSigningEnv) != 0 {
				t.Fatalf("original=%d recorded=%d wrong replay accounting: %+v", originals.Load(), recorded.Load(), stats)
			}
			skipped := 0
			for _, e := range bus.History(0) {
				if bytes.Contains(e.Data, []byte(token)) || bytes.Contains(bytes.ToLower(e.Data), []byte(strings.ToLower(gd250IngressHeader))) {
					t.Error("event disclosed ingress material")
				}
				var data struct {
					Outcome         string `json:"outcome"`
					Applied         bool   `json:"applied"`
					ReplayIndex     int    `json:"replay_index"`
					CommittedStatus int    `json:"committed_status"`
				}
				if e.Type == "http_req" && json.Unmarshal(e.Data, &data) == nil && data.Outcome == "signing_ingress_unauthenticated" {
					skipped++
					if data.Applied || data.ReplayIndex != 1 || tc.mode == "timeout_retry" && data.CommittedStatus != 204 {
						t.Error("invalid skip evidence")
					}
				}
			}
			if skipped != 5 {
				t.Errorf("reported %d sender denials, want 5", skipped)
			}
		})
	}
}

func TestGD250ConcurrentSenderDecisionsAreIndependent(t *testing.T) {
	secret, token := gd250Opaque(t), gd250Opaque(t)
	t.Setenv(gd250SigningEnv, secret)
	p := New(nil, fault.Config{Rules: gd250Rules("concurrent")}, nil)
	entered, release, copies := make(chan string, 2), make(chan struct{}), make(chan string, 2)
	p.SetOptions(Options{IngressToken: gd250Verifier(t, token), CassetteUpstream: func(r *http.Request) (*http.Response, error) {
		if r.Header.Get("X-Glitchdeck-Replay") == "" {
			entered <- r.URL.Path
			select {
			case <-release:
			case <-r.Context().Done():
			}
		} else {
			copies <- r.URL.Path
		}
		return &http.Response{StatusCode: 204, Body: http.NoBody}, nil
	}})
	url := gd250Start(t, p, ":0")
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	done := make(chan error, 2)
	send := func(path, proof string) {
		r, err := http.NewRequestWithContext(ctx, http.MethodPost, url+path, strings.NewReader("body"))
		if err != nil {
			done <- err
			return
		}
		if proof != "" {
			r.Header.Set(gd250IngressHeader, proof)
		}
		res, err := client.Do(r)
		if err == nil {
			res.Body.Close()
		}
		done <- err
	}
	for _, sender := range []struct{ path, proof string }{{"/authenticated", token}, {"/anonymous", ""}} {
		go send(sender.path, sender.proof)
		select {
		case path := <-entered:
			if path != sender.path {
				t.Errorf("unexpected original path: %s", path)
			}
		case <-ctx.Done():
			t.Fatal("original did not arrive")
		}
	}
	close(release)
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	settleReplays(t, p)
	if len(copies) != 1 || <-copies != "/authenticated" {
		t.Fatal("authenticated and anonymous senders were not isolated")
	}
}

func TestGD250RecipientAndPreserveRemainIndependent(t *testing.T) {
	token := gd250Opaque(t)
	t.Setenv(gd250SigningEnv, gd250Opaque(t))
	verifier := gd250Verifier(t, token)
	for _, mode := range []string{"fresh", "preserve"} {
		var copies atomic.Int32
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Stripe-Signature") != "original" || r.Header.Get(gd250IngressHeader) != "" {
				t.Error("header contract changed")
			}
			if r.Header.Get("X-Glitchdeck-Replay") != "" {
				copies.Add(1)
			}
			w.WriteHeader(204)
		}))
		defer up.Close()
		target, _ := ParseTarget("http://127.0.0.2")
		p := New(target, fault.Config{Rules: gd250Rules("sequential", mode)}, nil)
		p.SetOptions(Options{IngressToken: verifier, AllowLoopbackEgress: true})
		if _, err := p.PrepareServe(gd250Listener{gd250Bind(t, "127.0.0.1:0"), &net.TCPAddr{IP: net.ParseIP("2001:db8::7")}}); err != nil {
			t.Fatal(err)
		}
		r := webhookRequest(up.URL+"/webhook", "body")
		r.Header.Set("Stripe-Signature", "original")
		if mode == "fresh" {
			r.Header.Set(gd250IngressHeader, token)
		}
		w := httptest.NewRecorder()
		p.ServeHTTP(w, r)
		settleReplays(t, p)
		stats := p.Stats()["delivery"].Replays
		if w.Code != 204 || stats == nil {
			t.Fatalf("%s original: status=%d", mode, w.Code)
		}
		if (mode == "preserve" && copies.Load() != 1) || (mode == "fresh" && (copies.Load() != 0 || stats.Outcomes["signing_recipient_mismatch"] != 1)) {
			t.Fatalf("%s copies=%d stats=%+v", mode, copies.Load(), stats)
		}
		p.Close()
	}
}

func TestGD250ScriptedOriginalDoesNotGrantSenderProof(t *testing.T) {
	secret, token := gd250Opaque(t), gd250Opaque(t)
	t.Setenv(gd250SigningEnv, secret)
	const body = "scripted payload"
	var originals, copies atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Glitchdeck-Replay") == "" {
			originals.Add(1)
			if _, ok := verifyStripeDelivery(r.Header.Get("Stripe-Signature"), secret, body, time.Now().Unix()); !ok {
				t.Error("scripted original was not signed")
			}
		} else {
			copies.Add(1)
		}
		w.WriteHeader(204)
	}))
	defer up.Close()
	target, err := ParseTarget(up.URL)
	if err != nil {
		t.Fatal(err)
	}
	p := New(target, fault.Config{Rules: gd250Rules()}, nil)
	p.SetOptions(Options{IngressToken: gd250Verifier(t, token), AllowLoopbackEgress: true, TakeStepSigner: func(string) func(http.Header) bool {
		return func(header http.Header) bool {
			return (signing.Config{Scheme: "stripe", SecretEnv: gd250SigningEnv}).Apply(header, []byte(body), p.SigningSensitive())
		}
	}})
	endpoint := gd250Start(t, p, ":0")
	client := http.Client{Timeout: 3 * time.Second}
	resp, err := client.Post(endpoint+"/scripted", "text/plain", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	settleReplays(t, p)
	stats := p.Stats()["delivery"].Replays
	if resp.StatusCode != 204 || originals.Load() != 1 || copies.Load() != 0 || stats == nil || stats.Outcomes["signing_ingress_unauthenticated"] != 1 {
		t.Fatalf("scripted flow changed: status=%d originals=%d copies=%d stats=%+v", resp.StatusCode, originals.Load(), copies.Load(), stats)
	}
}
