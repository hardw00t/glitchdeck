package ui

import (
	"bytes"
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/localweb"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/tape"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

//go:embed dist/*
var assets embed.FS

const maxInput = 16 << 20

type Options struct {
	Target, Listen, UI, DemoURL, ProxyAuth string
	Recording                              *Recording
	IgnoreJSONPaths                        []string
	BlockLiveSigning                       bool
}

type control struct {
	Options
	p           *proxy.Proxy
	bus         *telemetry.Bus
	client      *http.Client
	cfgMu       sync.Mutex
	rec         *recorder
	broken      atomic.Bool
	streamSlots chan struct{}
	streamID    atomic.Uint64

	demoStateBlocked bool
}

func New(p *proxy.Proxy, bus *telemetry.Bus, opts Options) http.Handler {
	c := &control{Options: opts, p: p, bus: bus, client: &http.Client{
		Timeout:       25 * time.Second,
		Transport:     &http.Transport{DisableCompression: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	c.streamSlots = make(chan struct{}, 4)
	if opts.Recording != nil {
		c.rec = &opts.Recording.rec
	} else {
		c.rec = &recorder{}
		c.rec.setIgnoreJSONPaths(opts.IgnoreJSONPaths)
		c.rec.attach(p)
	}
	if demo, err := url.Parse(opts.DemoURL); err == nil && demo.Scheme == "http" {
		c.rec.mu.Lock()
		c.rec.demoHTTPAuthority = demo.Host
		c.rec.mu.Unlock()
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/state", func(w http.ResponseWriter, r *http.Request) {
		registry := c.p.SigningSensitive()
		_, revision := registry.State()
		cfg := c.p.Config()
		tls, fingerprint := c.p.TLSInfo()
		var ca any
		if fingerprint != "" {
			ca = fingerprint
		}
		target := ""
		if u, err := url.Parse(c.Target); err == nil && u.Scheme != "" && u.Host != "" {
			target = u.Scheme + "://" + u.Host
		}
		c.respondFaultState(w, registry, revision, map[string]any{
			"target": target, "listen": c.Listen, "ui": c.UI, "demo_mode": c.DemoURL != "",
			"seed": cfg.Seed, "seq": c.p.Seq(), "rules": rules(cfg), "tls_mitm": tls,
			"capabilities": map[string]any{"sse": true, "h2": true, "grpc": true, "tls_mitm": tls, "ca_fingerprint": ca},
		})
	})
	mux.HandleFunc("GET /api/history", c.history)
	mux.HandleFunc("GET /api/events", c.events)
	mux.HandleFunc("GET /api/faults", c.faults)
	mux.HandleFunc("GET /api/faults/schema", faultSchema)
	mux.HandleFunc("POST /api/faults", c.mutateFault)
	mux.HandleFunc("PUT /api/faults/{id}", c.mutateFault)
	mux.HandleFunc("DELETE /api/faults/{id}", c.mutateFault)
	mux.HandleFunc("PUT /api/faults", c.replace)
	mux.HandleFunc("PATCH /api/faults/{id}", c.patch)
	mux.HandleFunc("POST /api/reset", c.reset)
	mux.HandleFunc("GET /api/tape/status", func(w http.ResponseWriter, r *http.Request) { respond(w, c.rec.status()) })
	mux.HandleFunc("POST /api/tape/record", c.startRecording)
	mux.HandleFunc("POST /api/tape/stop", c.stopRecording)
	mux.HandleFunc("GET /api/tape/export", c.export)
	mux.HandleFunc("POST /api/tape/import", c.importTape)
	mux.HandleFunc("POST /api/demo/stream", c.demoStream)
	mux.HandleFunc("POST /api/demo/grpc", c.demoGRPC)
	if c.DemoURL != "" {
		mux.HandleFunc("GET /api/demo/state", c.demoState)
		mux.HandleFunc("POST /api/demo/trigger", c.trigger)
		mux.HandleFunc("POST /api/demo/checkout", c.trigger)
		mux.HandleFunc("GET /api/demo/ticker", func(w http.ResponseWriter, r *http.Request) {
			req := r.Clone(r.Context())
			// The control listener has already checked the browser's origin.
			req.Header.Del("Origin")
			req.URL.Path, req.URL.RawPath, req.URL.RawQuery = "/ws/ticker", "", ""
			req.RequestURI = req.URL.Path
			c.authenticateProxy(req)
			c.p.ServeHTTP(w, req)
		})
		mux.HandleFunc("POST /api/demo/ticker-state", func(w http.ResponseWriter, r *http.Request) {
			var state struct {
				Broken *bool `json:"broken"`
			}
			if !decode(w, r, &state) {
				return
			}
			if state.Broken == nil {
				http.Error(w, "broken is required", 400)
				return
			}
			c.broken.Store(*state.Broken)
			if *state.Broken {
				c.rec.tickerStalled()
			}
			respond(w, map[string]bool{"broken": *state.Broken})
		})
	}
	dist, err := fs.Sub(assets, "dist")
	if err != nil {
		panic(err)
	}
	mux.Handle("GET /", http.FileServer(http.FS(dist)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !localweb.LoopbackPeer(r) {
			http.Error(w, "control requires a loopback peer", http.StatusForbidden)
			return
		}
		if !localweb.Allowed(r, c.UI) {
			http.Error(w, "untrusted control host or origin", http.StatusForbidden)
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; connect-src 'self' ws://"+r.Host+"; img-src 'self' data:; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
		w.Header().Set("X-Frame-Options", "DENY")
		mux.ServeHTTP(w, r)
	})
}

func (c *control) startRecording(w http.ResponseWriter, r *http.Request) {
	c.cfgMu.Lock()
	var status recordingStatus
	c.p.CaptureRecordingBoundary(func(nextSeq uint64, activeStreams int, cfg fault.Config, usedBurst bool) {
		status = c.rec.start(nextSeq-1, activeStreams, cfg, usedBurst)
	})
	c.cfgMu.Unlock()
	respond(w, status)
}

func (c *control) stopRecording(w http.ResponseWriter, r *http.Request) {
	c.cfgMu.Lock()
	status := c.rec.stop()
	c.cfgMu.Unlock()
	respond(w, status)
}

func respond(w http.ResponseWriter, value any) {
	respondStatus(w, http.StatusOK, value)
}

func respondStatus(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func (c *control) respondFaultState(w http.ResponseWriter, registry *signing.Sensitive, revision uint64, state map[string]any) {
	data, err := json.Marshal(c.p.PublicFaultState(state))
	if err != nil {
		http.Error(w, "unable to encode fault state", http.StatusInternalServerError)
		return
	}
	written, _ := c.publishScreened(registry, revision, nil, 0, func() error {
		rc := http.NewResponseController(w)
		_ = rc.SetWriteDeadline(time.Now().Add(5 * time.Second))
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if _, err := w.Write(append(data, '\n')); err != nil {
			return err
		}
		return rc.Flush()
	})
	if !written {
		http.Error(w, "signing registry changed", http.StatusConflict)
	}
}

func readJSON(w http.ResponseWriter, r *http.Request, dest any) error {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxInput))
	d.DisallowUnknownFields()
	if err := d.Decode(dest); err != nil {
		return err
	}
	if err := d.Decode(new(any)); err != io.EOF {
		return errors.New("expected one JSON value")
	}
	return nil
}

func decode(w http.ResponseWriter, r *http.Request, dest any) bool {
	if err := readJSON(w, r, dest); err != nil {
		http.Error(w, err.Error(), 400)
		return false
	}
	return true
}

func rules(cfg fault.Config) []fault.Rule {
	if cfg.Rules == nil {
		return []fault.Rule{}
	}
	return cfg.Rules
}

func (c *control) history(w http.ResponseWriter, r *http.Request) {
	limit := 200
	if raw := r.URL.Query().Get("limit"); raw != "" {
		var err error
		limit, err = strconv.Atoi(raw)
		if err != nil || limit < 1 {
			http.Error(w, "limit must be a positive integer", 400)
			return
		}
	}
	registry := c.p.SigningSensitive()
	_, revision := registry.State()
	data, err := json.Marshal(c.bus.History(limit))
	if err != nil {
		http.Error(w, "unable to encode history", http.StatusInternalServerError)
		return
	}
	written, _ := c.publishScreened(registry, revision, nil, 0, func() error {
		rc := http.NewResponseController(w)
		_ = rc.SetWriteDeadline(time.Now().Add(5 * time.Second))
		w.Header().Set("Content-Type", "application/json")
		if _, err := w.Write(append(data, '\n')); err != nil {
			return err
		}
		return rc.Flush()
	})
	if !written {
		http.Error(w, "signing registry changed", http.StatusConflict)
	}
}

func (c *control) events(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache, no-transform")
	history, ch, unsubscribe := c.bus.Subscribe()
	defer unsubscribe()
	rc := http.NewResponseController(w)
	write := func(format string, a ...any) bool {
		_ = rc.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_, err := fmt.Fprintf(w, format, a...)
		return err == nil && rc.Flush() == nil
	}
	writeEvent := func(e telemetry.Event) bool {
		registry := c.p.SigningSensitive()
		_, revision := registry.State()
		e = c.bus.Filter(e)
		written, err := c.publishScreened(registry, revision, nil, 0, func() error {
			_ = rc.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if _, err := fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", e.ID, e.Type, e.Data); err != nil {
				return err
			}
			return rc.Flush()
		})
		return written && err == nil
	}
	if !write(": connected\n\n") {
		return
	}
	if last, err := strconv.ParseUint(r.Header.Get("Last-Event-ID"), 10, 64); err == nil {
		for _, e := range history {
			if e.ID > last && !writeEvent(e) {
				return
			}
		}
	}
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			if !write(": keep-alive\n\n") {
				return
			}
		case e := <-ch:
			if !writeEvent(e) {
				return
			}
		}
	}
}

func (c *control) changed(cfg fault.Config) map[string]any {
	state := map[string]any{"rules": rules(cfg), "seed": cfg.Seed, "seq": c.p.Seq()}
	c.p.PublishFaultState(c.bus, state)
	return state
}

var errLiveSigning = errors.New("live signing requires child output protection; start exec with a signing-enabled tape")

func (c *control) set(cfg fault.Config, scheduled ...[]fault.Rule) (map[string]any, error) {
	if err := fault.CheckSigningDebug(cfg.Rules); err != nil {
		return nil, err
	}
	if c.BlockLiveSigning && (tape.Tape{Rules: cfg.Rules}).HasSigning() {
		return nil, errLiveSigning
	}
	if err := fault.Validate(cfg); err != nil {
		return nil, err
	}
	before, err := c.p.SetConfigAt(cfg, scheduled...)
	if err != nil {
		return nil, err
	}
	c.rec.changed(before, cfg)
	return c.changed(cfg), nil
}

func (c *control) respondConfig(w http.ResponseWriter, state map[string]any, err error) {
	if err != nil {
		http.Error(w, screenFaultMessage(c.p.SigningSensitive(), err.Error()), http.StatusBadRequest)
		return
	}
	respond(w, c.p.PublicFaultState(state))
}

func (c *control) replace(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Rules []fault.Rule `json:"rules"`
		Seed  *uint64      `json:"seed"`
	}
	if err := readJSON(w, r, &req); err != nil {
		c.faultError(w, r, 400, "invalid_rule", "", "", err)
		return
	}
	if req.Rules == nil {
		c.faultError(w, r, 400, "invalid_rule", "", "", errors.New("rules array is required"))
		return
	}
	c.cfgMu.Lock()
	cfg := c.p.Config()
	cfg.Rules = req.Rules
	if req.Seed != nil {
		cfg.Seed = *req.Seed
	}
	state, err := c.set(cfg)
	c.cfgMu.Unlock()
	if err != nil {
		c.invalidFault(w, r, "", err)
		return
	}
	respond(w, c.p.PublicFaultState(state))
}

func (c *control) patch(w http.ResponseWriter, r *http.Request) {
	var patch struct {
		Enabled *bool           `json:"enabled"`
		Match   json.RawMessage `json:"match"`
		Params  map[string]any  `json:"params"`
	}
	id := r.PathValue("id")
	if err := readJSON(w, r, &patch); err != nil {
		c.faultError(w, r, 400, "invalid_rule", id, "", err)
		return
	}
	c.cfgMu.Lock()
	state, err := c.patchConfig(id, patch.Enabled, patch.Match, patch.Params)
	c.cfgMu.Unlock()
	if errors.Is(err, errRuleNotFound) {
		c.faultError(w, r, 404, "not_found", id, "", errRuleNotFound)
		return
	}
	if err != nil {
		c.invalidFault(w, r, id, err)
		return
	}
	respond(w, c.p.PublicFaultState(state))
}

var errRuleNotFound = errors.New("rule not found")

func (c *control) patchConfig(id string, enabled *bool, match json.RawMessage, params map[string]any) (map[string]any, error) {
	cfg := c.p.Config()
	for i := range cfg.Rules {
		rule := &cfg.Rules[i]
		if rule.ID != id {
			continue
		}
		if enabled != nil {
			rule.Enabled = *enabled
		}
		if len(match) != 0 {
			d := json.NewDecoder(bytes.NewReader(match))
			d.DisallowUnknownFields()
			if err := d.Decode(&rule.Match); err != nil {
				return nil, err
			}
		}
		for k, v := range params {
			if rule.Fault.Params == nil {
				rule.Fault.Params = make(map[string]any, len(params))
			}
			rule.Fault.Params[k] = v
		}
		return c.set(cfg)
	}
	return nil, errRuleNotFound
}

func (c *control) reset(w http.ResponseWriter, r *http.Request) {
	c.cfgMu.Lock()
	registry := c.p.SigningSensitive()
	var resetErr bool
	c.p.ResetWith(func() {
		c.bus.Clear()
		c.rec.reset()
		c.broken.Store(false)
		if c.DemoURL != "" {
			status, _, err := c.call(r.Context(), http.MethodPost, c.DemoURL+"/api/reset", nil)
			resetErr = err != nil || status >= 400
		}
		c.demoStateBlocked = resetErr && (c.demoStateBlocked || registry.Active())
	})
	c.changed(c.p.Config())
	c.cfgMu.Unlock()
	if resetErr {
		http.Error(w, "demo reset failed", http.StatusBadGateway)
		return
	}
	respond(w, map[string]bool{"ok": true})
}

func (c *control) publishScreened(registry *signing.Sensitive, revision uint64, capture *signing.Sensitive, captureRevision uint64, publish func() error) (bool, error) {
	written := false
	_, err := c.p.WithSigningRegistry(registry, func() error {
		writeCapture := func() error {
			if capture == nil || capture == registry {
				written = true
				return publish()
			}
			var err error
			written, err = capture.WithRevision(captureRevision, publish)
			return err
		}
		if registry == nil {
			return writeCapture()
		}
		_, err := registry.WithRevision(revision, writeCapture)
		return err
	})
	return written, err
}

func (c *control) publishExport(registry *signing.Sensitive, revision uint64, capture *signing.Sensitive, captureRevision uint64, originalCapture *signing.Sensitive, started bool, publish func() error) (bool, error) {
	c.rec.mu.Lock()
	defer c.rec.mu.Unlock()
	if c.rec.signingCapture != originalCapture || !c.rec.started.IsZero() != started {
		return false, nil
	}
	return c.publishScreened(registry, revision, capture, captureRevision, publish)
}

func (c *control) export(w http.ResponseWriter, r *http.Request) {
	registry := c.p.SigningSensitive()
	_, revision := registry.State()
	c.cfgMu.Lock()
	c.rec.mu.Lock()
	originalCapture := c.rec.signingCapture
	capture := originalCapture
	started := !c.rec.started.IsZero()
	if !started {
		capture = registry
	}
	_, captureRevision := capture.State()
	doc := c.rec.tapeLocked(c.p.Config())
	c.rec.mu.Unlock()
	c.cfgMu.Unlock()
	doc.Name, doc.Target = "glitchdeck-recording", c.Target
	if doc.Version < 3 {
		doc.Version = 2
	}
	if c.DemoURL != "" {
		doc.Target = "demo"
		if doc.Version < 3 {
			doc.Assertions = []tape.Assertion{{Name: "demo invariants", HTTPGet: "/api/state", Direct: true, ExpectStatus: 200, JSONEq: map[string]any{"duplicate_charges": 0, "ws_broken": false}}}
		}
	}
	query, err := url.ParseQuery(r.URL.RawQuery)
	values, present := query["redact_secrets"]
	if err != nil || present && (len(values) != 1 || values[0] != "true" && values[0] != "false") {
		http.Error(w, "invalid redact_secrets", http.StatusBadRequest)
		return
	}
	redact := !present || values[0] == "true"
	doc, err = tape.PrepareExport(doc.WithAdditionalSigningProtection(registry), redact)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var data bytes.Buffer
	if err := tape.Encode(&data, doc); err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	written, _ := c.publishExport(registry, revision, capture, captureRevision, originalCapture, started, func() error {
		rc := http.NewResponseController(w)
		_ = rc.SetWriteDeadline(time.Now().Add(5 * time.Second))
		w.Header().Set("Content-Type", "application/x-yaml")
		w.Header().Set("Content-Disposition", `attachment; filename="tape.yaml"`)
		w.Header().Set("Cache-Control", "no-store")
		if doc.Truncated {
			w.Header().Set("X-Glitchdeck-Truncated", "true")
			w.Header().Set("X-Glitchdeck-Dropped-Entries", strconv.Itoa(doc.DroppedEntries))
			log.Printf("tape export truncated: dropped_entries=%d", doc.DroppedEntries)
		}
		if _, err := data.WriteTo(w); err != nil {
			return err
		}
		return rc.Flush()
	})
	if !written {
		http.Error(w, "signing registry changed", http.StatusConflict)
	}
}

func (c *control) importTape(w http.ResponseWriter, r *http.Request) {
	doc, err := tape.Decode(http.MaxBytesReader(w, r.Body, maxInput))
	if c.BlockLiveSigning && doc.HasSigning() {
		c.respondConfig(w, nil, errLiveSigning)
		return
	}
	if err != nil {
		c.respondConfig(w, nil, err)
		return
	}
	c.cfgMu.Lock()
	state, err := c.set(fault.Config{Seed: doc.Seed, Rules: doc.Rules}, doc.ScheduledRules()...)
	c.cfgMu.Unlock()
	c.respondConfig(w, state, err)
}

func (c *control) call(ctx context.Context, method, endpoint string, body []byte) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if req.URL.Host == c.Listen {
		c.authenticateProxy(req)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	return resp.StatusCode, data, err
}

func (c *control) authenticateProxy(r *http.Request) {
	if c.ProxyAuth != "" {
		r.SetBasicAuth("glitchdeck", c.ProxyAuth)
	}
}

func (c *control) demoState(w http.ResponseWriter, r *http.Request) {
	c.cfgMu.Lock()
	state := c.screenDemoState(r)
	c.cfgMu.Unlock()
	if state == nil {
		http.Error(w, "demo state unavailable", http.StatusBadGateway)
		return
	}
	respond(w, state)
}

func (c *control) screenDemoState(r *http.Request) map[string]json.RawMessage {
	if c.demoStateBlocked {
		return nil
	}
	registry := c.p.SigningSensitive()
	active, revision := registry.State()
	status, data, err := c.call(r.Context(), http.MethodGet, c.DemoURL+"/api/state", nil)
	var state map[string]json.RawMessage
	if err != nil || status != http.StatusOK || json.Unmarshal(data, &state) != nil || state == nil {
		return nil
	}
	if active {
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.UseNumber()
		for {
			token, err := decoder.Token()
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil
			}
			if number, ok := token.(json.Number); ok && registry.Matches(number.String()) {
				return nil
			}
		}
		for _, field := range []string{"orders", "charges"} {
			raw, ok := state[field]
			if !ok {
				continue
			}
			var entries []map[string]json.RawMessage
			if json.Unmarshal(raw, &entries) != nil {
				return nil
			}
			changed := false
			for _, entry := range entries {
				var id string
				if rawID, ok := entry["order_id"]; ok {
					if json.Unmarshal(rawID, &id) != nil {
						return nil
					}
					if registry.Matches(id) {
						entry["order_id"] = json.RawMessage(`"REDACTED"`)
						changed = true
					}
				}
			}
			if changed {
				state[field], _ = json.Marshal(entries)
			}
		}
	}
	state["ws_broken"] = json.RawMessage(strconv.FormatBool(c.broken.Load()))
	_, currentRevision := registry.State()
	if registry != c.p.SigningSensitive() || revision != currentRevision {
		return nil
	}
	return state
}

func localEndpoint(addr string) (string, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", err
	}
	if host == "" || net.ParseIP(host).IsUnspecified() {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port), nil
}

func (c *control) trigger(w http.ResponseWriter, r *http.Request) {
	base, err := localEndpoint(c.Listen)
	if err != nil {
		http.Error(w, "proxy listen address unavailable", http.StatusBadGateway)
		return
	}
	rule := fault.MatchRule(c.p.Config(), http.MethodPost, "/checkout", c.p.Seq()+1, false)
	brokenCheckout := rule != nil && rule.Fault.Type == "tcp-rst"
	body, _ := json.Marshal(map[string]any{
		"order_id":     "ord-" + strconv.FormatInt(time.Now().UnixNano(), 36),
		"amount_cents": 9900, "charge": brokenCheckout,
	})
	status, retries, err := c.retry(r.Context(), base+"/checkout", body)
	if err == nil && status >= 200 && status < 300 && !brokenCheckout {
		var n int
		status, n, err = c.retry(r.Context(), base+"/webhooks/payment", body)
		retries += n
	}
	result := map[string]any{"status": status, "retries": retries}
	if err != nil {
		result["error"] = err.Error()
	}
	respond(w, result)
}

func (c *control) retry(ctx context.Context, endpoint string, body []byte) (int, int, error) {
	status, _, err := c.call(ctx, http.MethodPost, endpoint, body)
	if err != nil && !errors.Is(err, context.Canceled) {
		// This client intentionally retries an ambiguous checkout without an idempotency key.
		status, _, err = c.call(ctx, http.MethodPost, endpoint, body)
		return status, 1, err
	}
	var retries int
	for status == http.StatusTooManyRequests && retries < 6 {
		timer := time.NewTimer(120 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return status, retries, ctx.Err()
		case <-timer.C:
		}
		retries++
		status, _, err = c.call(ctx, http.MethodPost, endpoint, body)
	}
	return status, retries, err
}
