package proxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/signing"
)

type replayDialOriginKey struct{}

// Accounting-only metadata. A replay never inherits the reverse policy key.
type replayDialOrigin struct {
	client    context.Context
	reverse   bool
	completed atomic.Bool // Set before the server cancels a normally completed request.
}

type replayTiming struct {
	mu          sync.Mutex
	first, last time.Time
	p           *Proxy
	gen         uint64
	id          string
	applied     sync.Once
}

func (t *replayTiming) start() {
	now := time.Now()
	t.mu.Lock()
	if t.first.IsZero() || now.Before(t.first) {
		t.first = now
	}
	if now.After(t.last) {
		t.last = now
	}
	t.mu.Unlock()
}
func (t *replayTiming) record() {
	t.mu.Lock()
	skew := t.last.Sub(t.first).Milliseconds()
	t.mu.Unlock()
	t.p.updateReplay(t.gen, t.id, "concurrent", func(s *ReplayStats) {
		if s.MaxSkewMS == nil || skew > *s.MaxSkewMS {
			s.MaxSkewMS = &skew
		}
	})
}

func newReplayStats(mode string) *ReplayStats {
	return &ReplayStats{Mode: mode, Status: make(map[string]uint64), Outcomes: make(map[string]uint64)}
}

func (s *RuleStats) replay(mode string) *ReplayStats {
	if s.Replays == nil {
		s.Replays = newReplayStats(mode)
	}
	if s.Replays.Mode == mode {
		return s.Replays
	}
	if s.Replays.ByMode == nil {
		first := s.Replays
		s.Replays = &ReplayStats{Mode: "mixed", ByMode: map[string]*ReplayStats{first.Mode: first}}
	}
	if s.Replays.ByMode[mode] == nil {
		s.Replays.ByMode[mode] = newReplayStats(mode)
	}
	return s.Replays.ByMode[mode]
}

func (s *ReplayStats) addStatus(code string, count uint64) {
	n := len(s.Status)
	if s.Status["other"] != 0 {
		n--
	}
	if n >= 16 && s.Status[code] == 0 {
		code = "other"
	}
	s.Status[code] += count
}

func (p *Proxy) updateReplay(gen uint64, id, mode string, fn func(*ReplayStats)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if gen != p.generation {
		return
	}
	v := p.stats[id]
	if p.applied == nil {
		p.applied = make(map[appliedKey]uint64)
	}
	key := appliedKey{RuleID: id, Type: "dup-webhook"}
	if _, ok := p.applied[key]; !ok {
		p.applied[key] = 0
	}
	fn(v.replay(mode))
	p.stats[id] = v
}
func (p *Proxy) recordOriginal(gen uint64, rule *fault.Rule, mode string, status int, outcome string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.ctx.Err() != nil || gen != p.generation {
		return false
	}
	v := p.stats[rule.ID]
	stats := v.replay(mode)
	stats.CommittedStatus, stats.OriginalOutcome = status, outcome
	countOriginal := !freshReplay(rule.Fault.Params)
	if countOriginal {
		v.Applied++
	}
	p.stats[rule.ID] = v
	if p.applied == nil {
		p.applied = make(map[appliedKey]uint64)
	}
	key := appliedKey{RuleID: rule.ID, Type: rule.Fault.Type}
	if countOriginal {
		p.applied[key]++
	} else if _, ok := p.applied[key]; !ok {
		p.applied[key] = 0
	}
	return true
}
func replayError(err error) string {
	if errors.Is(err, errEgressDenied) {
		return "egress_denied"
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "timeout"
	}
	var timeout net.Error
	if errors.As(err, &timeout) && timeout.Timeout() {
		return "timeout"
	}
	if errors.Is(err, context.Canceled) {
		return "canceled"
	}
	return "transport_error"
}
func (p *Proxy) replayCapacity(gen, seq uint64, rule *fault.Rule, mode string, firstIndex, count int, originalOutcome string, committedStatus int) {
	p.mu.Lock()
	if gen != p.generation {
		p.mu.Unlock()
		return
	}
	v := p.stats[rule.ID]
	v.skip("replay_capacity_exceeded")
	if p.applied == nil {
		p.applied = make(map[appliedKey]uint64)
	}
	key := appliedKey{RuleID: rule.ID, Type: rule.Fault.Type}
	if p.replayCapacitySkips == nil {
		p.replayCapacitySkips = make(map[appliedKey]uint64)
	}
	p.replayCapacitySkips[key]++
	if _, ok := p.applied[key]; !ok {
		p.applied[key] = 0
	}
	v.replay(mode).Outcomes["capacity_exceeded"] += uint64(count)
	p.stats[rule.ID] = v
	if p.replayWarned == nil {
		p.replayWarned = make(map[string]bool)
	}
	report := !p.replayWarned[rule.ID] && !p.options.SuppressStderr
	p.replayWarned[rule.ID] = true
	p.mu.Unlock()
	for i := firstIndex; i < firstIndex+count; i++ {
		event := map[string]any{"seq": seq, "fault": "dup-webhook", "rule_id": rule.ID, "applied": false, "replay_index": i, "replay_mode": mode, "outcome": "capacity_exceeded"}
		if mode == "timeout_retry" {
			event["original_outcome"] = originalOutcome
			event["committed_status"] = committedStatus
		}
		var metadata uint32
		if mode == "timeout_retry" {
			metadata = previewMetadataReplayTrailersIncomplete
			if p.signingEnabled() {
				metadata |= previewMetadataProtected
			}
		}
		p.publishWithMetadata(gen, "http_req", event, metadata)
	}
	if report {
		ruleName := rule.ID
		if sensitive := p.SigningSensitive(); mode == "timeout_retry" && p.signingEnabled() || UnsafeFaultLabel(sensitive, ruleName) {
			ruleName = "[redacted]"
		}
		fmt.Fprintf(os.Stderr, "rule %q: webhook replay capacity exceeded\n", ruleName)
	}
}
func (p *Proxy) concurrentReplays(r *http.Request, body []byte, seq, gen uint64, rule *fault.Rule, params map[string]any) (func(bool), *replayTiming) {
	count := fault.Int(params, "count", 2) - 1
	clock := &replayTiming{p: p, gen: gen, id: rule.ID}
	start := make(chan struct{})
	var once sync.Once
	proceed := false
	release := func(ok bool) { once.Do(func() { proceed = ok; close(start) }) }
	p.mu.Lock()
	ctx := p.ctx
	if p.closed || ctx.Err() != nil || gen != p.generation {
		p.mu.Unlock()
		for i := 1; i <= count; i++ {
			p.replaySkipped(gen, seq, rule, "concurrent", i, "canceled", "", 0, "")
		}
		return nil, nil
	}
	if p.pending+count > 64 {
		p.mu.Unlock()
		p.replayCapacity(gen, seq, rule, "concurrent", 1, count, "", 0)
		return nil, nil
	}
	for range count {
		p.beginPendingLocked()
		p.pending++
	}
	p.replayWorkers.Add(count)
	p.mu.Unlock()
	for i := 1; i <= count; i++ {
		go func(index int) {
			defer p.replayWorkers.Done()
			defer p.finishReplay()
			select {
			case <-start:
			case <-ctx.Done():
				p.replaySkipped(gen, seq, rule, "concurrent", index, "canceled", "", 0, "")
				return
			}
			if !proceed || ctx.Err() != nil {
				p.replaySkipped(gen, seq, rule, "concurrent", index, "canceled", "", 0, "")
				return
			}
			p.sendReplay(ctx, r, body, seq, gen, rule, params, index, clock, "", 0)
		}(i)
	}
	return release, clock
}
func (p *Proxy) sequentialReplays(r *http.Request, body []byte, seq, gen uint64, rule *fault.Rule, params map[string]any) bool {
	count := fault.Int(params, "count", 2) - 1
	const mode = "sequential"
	delay := time.Duration(fault.Int(params, "delay_ms", 150)) * time.Millisecond
	u := r.URL
	if !u.IsAbs() {
		u = p.target
	}
	if p.options.CassetteUpstream == nil && (u == nil || !p.allowed(u.Hostname(), upstreamPort(u.Scheme, u.Port()))) {
		authority := ""
		if u != nil {
			authority = u.Host
		}
		host := p.noteReplayAdmissionDenial(gen, authority, count)
		for i := 1; i <= count; i++ {
			p.skipDeniedReplay(gen, seq, rule, host, deniedReplay{index: i, mode: mode})
		}
		return false
	}
	p.mu.Lock()
	ctx := p.ctx
	if p.closed || ctx.Err() != nil || gen != p.generation {
		p.mu.Unlock()
		for i := 1; i <= count; i++ {
			p.replaySkipped(gen, seq, rule, mode, i, "canceled", "", 0, "")
		}
		return false
	}
	admitted := min(count, max(0, 64-p.active))
	for range admitted {
		p.beginPendingLocked()
		p.pending++
	}
	p.replayWorkers.Add(admitted)
	p.mu.Unlock()
	if admitted < count {
		p.replayCapacity(gen, seq, rule, mode, admitted+1, count-admitted, "", 0)
	}
	var clock *replayTiming
	if admitted > 0 && freshReplay(params) {
		clock = &replayTiming{}
	}
	for i := 1; i <= admitted; i++ {
		go func(index int) {
			defer p.replayWorkers.Done()
			defer p.finishReplay()
			if !wait(ctx, time.Duration(index)*delay) {
				p.replaySkipped(gen, seq, rule, mode, index, "canceled", "", 0, "")
				return
			}
			p.sendReplay(ctx, r, body, seq, gen, rule, params, index, clock, "", 0)
		}(i)
	}
	return admitted > 0
}
func freshReplay(params map[string]any) bool {
	value, ok := params["signing"]
	if !ok {
		return false
	}
	fields, _ := value.(map[string]any)
	return fault.String(fields, "mode", "") != "preserve"
}

func sameASCIIReplayHost(a, b string) bool {
	if a == "" || len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		// The standard library does not expose the HTTP transport's IDNA lookup profile.
		if a[i] <= ' ' || a[i] >= 0x7f || b[i] <= ' ' || b[i] >= 0x7f {
			return false
		}
	}
	return strings.ToLower(a) == strings.ToLower(b)
}

func sameReplayOrigin(recipient, target *url.URL) bool {
	if target == nil || recipient.Opaque != "" || target.Opaque != "" {
		return false
	}
	scheme := strings.ToLower(recipient.Scheme)
	return (scheme == "http" || scheme == "https") &&
		strings.EqualFold(scheme, target.Scheme) &&
		sameASCIIReplayHost(recipient.Hostname(), target.Hostname()) &&
		upstreamPort(scheme, recipient.Port()) == upstreamPort(scheme, target.Port())
}

type originalTrailerMetadataKey struct{}

// sendReplay returns true when a late signing failure must stop a retry chain.
func (p *Proxy) sendReplay(ctx context.Context, r *http.Request, body []byte, seq, gen uint64, rule *fault.Rule, params map[string]any, index int, clock *replayTiming, originalOutcome string, committedStatus int) bool {
	mode := fault.String(params, "mode", "sequential")
	metadata, _ := ctx.Value(originalTrailerMetadataKey{}).(uint32)
	if metadata&previewMetadataReplayTrailersIncomplete != 0 && p.signingEnabled() {
		metadata |= previewMetadataProtected
	}
	if local := r.Context().Value(http.LocalAddrContextKey); local != nil {
		ctx = context.WithValue(ctx, http.LocalAddrContextKey, local)
	}
	q := p.upstream(r, body, ctx)
	if q == nil || p.options.CassetteUpstream == nil && !p.allowed(q.URL.Hostname(), upstreamPort(q.URL.Scheme, q.URL.Port())) {
		authority := ""
		if q != nil {
			authority = q.URL.Host
		}
		host := p.noteReplayAdmissionDenial(gen, authority, 1, metadata)
		p.skipDeniedReplay(gen, seq, rule, host, deniedReplay{index: index, mode: mode, originalOutcome: originalOutcome, committedStatus: committedStatus, metadata: metadata})
		return false
	}
	if fault.Bool(params, "replay_header", false) {
		q.Header.Set("X-Glitchdeck-Replay", strconv.Itoa(index))
	}
	replayCtx, cancel := context.WithTimeout(ctx, time.Duration(fault.Int(params, "replay_timeout_ms", 5000))*time.Millisecond)
	defer cancel()
	q = q.WithContext(replayCtx)
	signed := false
	var config signing.Config
	if value, ok := params["signing"]; ok {
		var err error
		config, err = signing.Parse(value, "fault.params.signing")
		if err != nil {
			p.replaySkipped(gen, seq, rule, mode, index, "invalid_signing", originalOutcome, committedStatus, "", metadata)
			return false
		}
		if signing.HTTP2DebugEnabled() {
			p.replaySkipped(gen, seq, rule, mode, index, signing.HTTP2DebugRefusal, originalOutcome, committedStatus, "", metadata)
			return false
		}
		if config.Mode != "preserve" && !p.replayIngressAllowed(r) {
			p.replaySkipped(gen, seq, rule, mode, index, "signing_ingress_unauthenticated", originalOutcome, committedStatus, "", metadata)
			return false
		}
		if config.Mode != "preserve" && p.options.InsecureUpstream && p.options.CassetteUpstream == nil {
			p.replaySkipped(gen, seq, rule, mode, index, "invalid_signing", originalOutcome, committedStatus, "", metadata)
			return false
		}
		if config.Mode != "preserve" && os.Getenv(config.SecretEnv) == "" {
			p.replaySkipped(gen, seq, rule, mode, index, signing.MissingSecret, originalOutcome, committedStatus, config.SecretEnv, metadata)
			return false
		}
		if config.Mode != "preserve" && p.options.CassetteUpstream == nil && !sameReplayOrigin(q.URL, p.target) {
			p.replaySkipped(gen, seq, rule, mode, index, "signing_recipient_mismatch", originalOutcome, committedStatus, "", metadata)
			return false
		}
		signed = true
		if config.Mode != "preserve" {
			for name := range q.Trailer {
				if strings.EqualFold(name, "Stripe-Signature") {
					delete(q.Trailer, name)
				}
			}
		}
		// An idle HTTP/1 connection can log unsolicited upstream bytes.
		q.Close = true
	}
	start := time.Now()
	trackSkew := clock != nil && mode == "concurrent"
	if trackSkew {
		clock.start()
	}
	var resp *http.Response
	var err error
	if p.options.CassetteUpstream != nil {
		if signed && !config.Apply(q.Header, body, p.SigningSensitive()) {
			p.replaySkipped(gen, seq, rule, mode, index, signing.MissingSecret, originalOutcome, committedStatus, config.SecretEnv, metadata)
			return true
		}
		resp, err = p.cassetteResponse(q)
	} else {
		h2c := r.ProtoMajor == 2 && q.URL.Scheme == "http"
		transport := p.transportFor(replayCtx, h2c)
		if signed && config.Mode != "preserve" {
			var cancelSign context.CancelCauseFunc
			q, cancelSign = signing.AtConnection(q, h2c, func(header http.Header) bool {
				return config.Apply(header, body, p.SigningSensitive())
			})
			defer cancelSign(nil)
		}
		resp, err = transport.RoundTrip(p.withInformationalSigning(q))
		if origin, _ := r.Context().Value(replayDialOriginKey{}).(*replayDialOrigin); origin != nil && (origin.client.Err() == nil || origin.completed.Load()) {
			p.noteRoundTripDial(replayCtx, gen, q.URL.Host, origin.reverse, replicaDial, err)
		}
		if context.Cause(q.Context()) == signing.ErrMissingSecret {
			p.replaySkipped(gen, seq, rule, mode, index, signing.MissingSecret, originalOutcome, committedStatus, config.SecretEnv, metadata)
			return true
		}
	}
	if trackSkew {
		clock.record()
	}
	status := 0
	var n int64
	if err == nil {
		trailerBody := p.observeResponseSigning(resp)
		status = resp.StatusCode
		n, err = io.Copy(io.Discard, io.LimitReader(resp.Body, maxBody))
		if trailerBody != nil && !trailerBody.eof {
			metadata |= previewMetadataReplayTrailersIncomplete
			if p.signingEnabled() {
				metadata |= previewMetadataProtected
			}
		}
		_ = resp.Body.Close()
	}
	outcome := "ok"
	if err != nil {
		outcome = replayError(err)
	} else if status == 409 {
		outcome = "conflict"
	} else if status >= 500 {
		outcome = "server_error"
	} else if status < 200 || status >= 300 {
		outcome = "client_error"
	}
	if clock != nil && outcome != "egress_denied" {
		clock.applied.Do(func() { p.countRule(gen, rule, "applied", "") })
	}
	p.updateReplay(gen, rule.ID, mode, func(s *ReplayStats) {
		if outcome != "egress_denied" {
			s.Sent++
		}
		s.Outcomes[outcome]++
		if status != 0 {
			s.addStatus(strconv.Itoa(status), 1)
		}
	})
	if ctx.Err() == nil && (outcome == "transport_error" || outcome == "timeout") {
		if signed || metadata&previewMetadataReplayTrailersIncomplete != 0 && (p.signingEnabled() || p.SigningSensitive().Active()) {
			err = fmt.Errorf("signed webhook replay: %s", outcome)
		}
		p.outcome(gen, Outcome{Seq: seq, Err: err})
	}
	if outcome == "egress_denied" {
		p.publishDeniedRequest(gen, seq, status, p.deniedHost(q.URL.Host), &deniedReplay{
			index: index, mode: mode, originalOutcome: originalOutcome, committedStatus: committedStatus, metadata: metadata,
		}, int64(len(body)), n)
		return false
	}
	event := map[string]any{"seq": seq, "ts_ms": start.UnixMilli(), "method": q.Method, "path": q.URL.RequestURI(), "status": status, "latency_ms": time.Since(start).Milliseconds(), "req_bytes": len(body), "resp_bytes": n, "fault": "dup-webhook", "rule_id": rule.ID, "applied": true, "replay_index": index, "replay_mode": mode, "outcome": outcome}
	if mode == "timeout_retry" {
		event["original_outcome"] = originalOutcome
		event["committed_status"] = committedStatus
	}
	p.publishWithMetadata(gen, "http_req", event, metadata)
	return false
}

func (p *Proxy) skipDeniedReplay(gen, seq uint64, rule *fault.Rule, host string, replay deniedReplay) {
	p.updateReplay(gen, rule.ID, replay.mode, func(s *ReplayStats) { s.Outcomes["egress_denied"]++ })
	p.publishDeniedRequest(gen, seq, 0, host, &replay, 0, 0)
}

func (p *Proxy) replaySkipped(gen, seq uint64, rule *fault.Rule, mode string, index int, outcome, originalOutcome string, committedStatus int, missingEnv string, metadata ...uint32) {
	p.updateReplay(gen, rule.ID, mode, func(s *ReplayStats) {
		s.Outcomes[outcome]++
		if missingEnv != "" {
			if s.MissingSigningEnv == nil {
				s.MissingSigningEnv = make(map[string]uint64)
			}
			s.MissingSigningEnv[missingEnv]++
		}
	})
	event := map[string]any{"seq": seq, "fault": "dup-webhook", "rule_id": rule.ID, "applied": false, "replay_index": index, "replay_mode": mode, "outcome": outcome}
	if missingEnv != "" {
		event["secret_env"] = missingEnv
	}
	if mode == "timeout_retry" {
		event["original_outcome"] = originalOutcome
		event["committed_status"] = committedStatus
	}
	var flags uint32
	if len(metadata) != 0 {
		flags = metadata[0]
	} else if mode == "timeout_retry" {
		flags = previewMetadataReplayTrailersIncomplete
	}
	if flags&previewMetadataReplayTrailersIncomplete != 0 && p.signingEnabled() {
		flags |= previewMetadataProtected
	}
	p.publishWithMetadata(gen, "http_req", event, flags)
}

func (p *Proxy) timeoutReplays(r *http.Request, body []byte, seq, gen uint64, rule *fault.Rule, params map[string]any) func(bool, string, int, uint32) {
	count := fault.Int(params, "count", 2) - 1
	p.mu.Lock()
	ctx := p.ctx
	if p.closed || ctx.Err() != nil || gen != p.generation {
		p.mu.Unlock()
		for i := 1; i <= count; i++ {
			p.replaySkipped(gen, seq, rule, "timeout_retry", i, "canceled", "", 0, "")
		}
		return nil
	}
	if p.pending+count > 64 {
		p.mu.Unlock()
		p.replayCapacity(gen, seq, rule, "timeout_retry", 1, count, "", 0)
		return nil
	}
	for range count {
		p.beginPendingLocked()
		p.pending++
	}
	p.replayWorkers.Add(count)
	p.mu.Unlock()
	start := make(chan struct{})
	var once sync.Once
	var proceed bool
	var originalOutcome string
	var committedStatus int
	var originalMetadata uint32
	release := func(ok bool, outcome string, status int, metadata uint32) {
		once.Do(func() {
			proceed, originalOutcome, committedStatus, originalMetadata = ok, outcome, status, metadata
			close(start)
		})
	}
	var clock *replayTiming
	if freshReplay(params) {
		clock = &replayTiming{}
	}
	var previous <-chan struct{}
	var signingStopped bool // Each worker reads after its predecessor closes done.
	for i := 1; i <= count; i++ {
		done := make(chan struct{})
		go func(index int, prev <-chan struct{}) {
			defer p.replayWorkers.Done()
			defer p.finishReplay()
			defer close(done)
			select {
			case <-start:
			case <-ctx.Done():
				p.replaySkipped(gen, seq, rule, "timeout_retry", index, "canceled", "", 0, "")
				return
			}
			if !proceed || ctx.Err() != nil {
				p.replaySkipped(gen, seq, rule, "timeout_retry", index, "canceled", originalOutcome, committedStatus, "", originalMetadata)
				return
			}
			if prev != nil {
				select {
				case <-prev:
				case <-ctx.Done():
					p.replaySkipped(gen, seq, rule, "timeout_retry", index, "canceled", originalOutcome, committedStatus, "", originalMetadata)
					return
				}
			}
			if signingStopped {
				return
			}
			if !wait(ctx, time.Duration(fault.Int(params, "delay_ms", 150))*time.Millisecond) {
				p.replaySkipped(gen, seq, rule, "timeout_retry", index, "canceled", originalOutcome, committedStatus, "", originalMetadata)
				return
			}
			replayCtx := context.WithValue(ctx, originalTrailerMetadataKey{}, originalMetadata)
			signingStopped = p.sendReplay(replayCtx, r, body, seq, gen, rule, params, index, clock, originalOutcome, committedStatus)
		}(i, previous)
		previous = done
	}
	return release
}
