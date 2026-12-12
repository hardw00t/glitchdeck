package proxy

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
)

// Q1: disabled fresh signing keys must be screened, while preserve keys are not read.
func TestDisabledFreshSigningKeyIsProtected(t *testing.T) {
	fresh := strings.Repeat("qR", 24)
	preserve := strings.Repeat("zY", 24)
	t.Setenv("GD246_FRESH", fresh)
	t.Setenv("GD246_PRESERVE", preserve)
	config := fault.Config{Rules: []fault.Rule{
		{ID: "fresh", Fault: fault.Fault{Type: "dup-webhook", Params: map[string]any{"signing": map[string]any{"scheme": "stripe", "secret_env": "GD246_FRESH"}}}},
		{ID: "preserve", Fault: fault.Fault{Type: "dup-webhook", Params: map[string]any{"signing": map[string]any{"scheme": "stripe", "secret_env": "GD246_PRESERVE", "mode": "preserve"}}}},
	}}
	for _, startup := range []bool{true, false} {
		initial := fault.Config{}
		if startup {
			initial = config
		}
		p := New(nil, initial, nil)
		bindGD250Loopback(t, p)
		if !startup {
			p.SetConfig(config)
		}
		if !p.SigningSensitive().Matches(fresh) || p.SigningSensitive().Matches(preserve) {
			t.Error("incorrect disabled signing key protection")
		}
		p.Close()
	}
}

// Q4: reset retains protection for observed values still present in rule fields.
func TestResetRetainsObservedConfigDigestProtection(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	other := strings.Repeat("cd", 32)
	encoded := strings.Repeat("ef", 32)
	cfg := fault.Config{Rules: []fault.Rule{
		{ID: "prefix-" + digest, Fault: fault.Fault{Type: "delay"}},
		{ID: base64.StdEncoding.EncodeToString([]byte(encoded)), Fault: fault.Fault{Type: "delay"}},
	}}
	p := New(nil, cfg, nil)
	defer p.Close()
	p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + digest + ",v1=" + other + ",v1=" + encoded}})
	p.Reset()
	data, err := json.Marshal(p.PublicFaultState(map[string]any{"rules": p.Config().Rules}))
	if err != nil || bytes.Contains(data, []byte(digest)) {
		t.Fatal("reset exposed a retained observed value")
	}
	if !p.SigningSensitive().Matches(encoded) {
		t.Fatal("reset dropped protection for a retained encoded value")
	}
	if p.SigningSensitive().Matches(other) {
		t.Fatal("reset retained unrelated observations")
	}
}

// Q12: passive observations screen the entire frame before preview clipping.
func TestPassiveSSEPreviewScreensBeforeClipping(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: "+strings.Repeat("x", 100)+digest+"\n\n")
	}))
	defer up.Close()
	p, bus := newEncodedSSEProxy(t, up.URL, encodedSSEConfig(map[string]any{"action": "stall", "stall_ms": 0}))
	p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + digest}})
	if p.signingPreview(strings.Repeat("x", 100)+digest, false) != "" {
		t.Fatal("passive registry did not screen the complete frame")
	}
	resp, err := http.Get("http://" + listenProxy(t, p) + "/")
	if err != nil {
		t.Fatal("SSE request failed")
	}
	_, err = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if err != nil || p.Wait(t.Context()) != nil {
		t.Fatal("SSE request did not finish")
	}
	for _, event := range bus.History(32) {
		if event.Type != "sse_event" {
			continue
		}
		var row struct {
			Kind    string `json:"kind"`
			Preview string `json:"preview"`
		}
		if json.Unmarshal(event.Data, &row) != nil {
			t.Fatal("invalid SSE event")
		}
		if row.Kind == "event" {
			if row.Preview != "" {
				t.Fatal("clipped preview exposed a sensitive fragment")
			}
			return
		}
	}
	t.Fatal("missing SSE event")
}

// Q12: later observations suppress previously clipped SSE previews in history.
func TestPassiveSSEClippedHistoryIsSuppressedAfterObservation(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "data: "+strings.Repeat("x", 100)+digest+"\n\n")
		_, _ = io.WriteString(w, "data: {\"value\":\"\\u0061"+digest[1:]+"\"}\n\n")
	}))
	defer up.Close()
	p, bus := newEncodedSSEProxy(t, up.URL, encodedSSEConfig(map[string]any{"action": "stall", "stall_ms": 0}))
	resp, err := http.Get("http://" + listenProxy(t, p) + "/")
	if err != nil {
		t.Fatal("SSE request failed")
	}
	_, err = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if err != nil || p.Wait(t.Context()) != nil {
		t.Fatal("SSE request did not finish")
	}
	p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + digest}})
	screened := 0
	for _, event := range bus.History(32) {
		if event.Type != "sse_event" {
			continue
		}
		var row struct {
			Kind    string `json:"kind"`
			Preview string `json:"preview"`
		}
		if json.Unmarshal(event.Data, &row) != nil {
			t.Fatal("invalid SSE event")
		}
		if row.Kind == "event" {
			if row.Preview != "" {
				t.Fatal("clipped history exposed a sensitive fragment")
			}
			screened++
		}
	}
	if screened != 2 {
		t.Fatal("missing SSE events")
	}
}
