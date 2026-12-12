package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestGD2418ProxyStartLateTargetSecret(t *testing.T) {
	s := NewServer(nil, nil, Options{})
	s.bus = telemetry.New()
	s.setProxy(proxy.New(nil, fault.Config{}, s.bus))
	defer s.stop()
	secret := "fixture-" + "target-secret"
	initial := s.tapeRegistry()
	p := labelPublication{name: "proxy_start", value: map[string]any{"target_url": "http://127.0.0.1/" + secret}, initial: initial, current: s.tapeRegistryState}
	t.Setenv("GD2418_TARGET", secret)
	(signing.Config{SecretEnv: "GD2418_TARGET"}).ObserveSecret(s.p.SigningSensitive())
	data, err := json.Marshal(p)
	if err != nil || bytes.Contains(data, []byte(secret)) || !bytes.Contains(data, []byte("[redacted]")) {
		t.Fatalf("target disclosed: %s (%v)", data, err)
	}
}

func TestGD2418ProxyStartBatchLateTargetSecret(t *testing.T) {
	secret := "fixture-" + "batch-target-secret"
	t.Setenv("GD2418_BATCH_TARGET", secret)
	batch, err := json.Marshal([]any{
		gd2414ToolCall(1, "proxy_start", map[string]any{"target": "http://127.0.0.1:1234/" + secret}),
		gd2414ToolCall(2, "fault_set", json.RawMessage(`{"rules":[{"id":"duplicate","enabled":true,"fault":{"type":"dup-webhook","params":{"signing":{"scheme":"stripe","secret_env":"GD2418_BATCH_TARGET"}}}}]}`)),
	})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := NewServer(bytes.NewReader(batch), &out, Options{}).Serve(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), secret) || !strings.Contains(out.String(), "[redacted]") {
		t.Fatalf("target disclosed or missing: %s", out.String())
	}
}

func TestGD2418TapeBatchUnfenceableWriter(t *testing.T) {
	secret := "fixture-" + "late-tape-label"
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"value":"different"}`))
	}))
	defer upstream.Close()
	w := &gd2415BlockedWriter{started: make(chan struct{}), release: make(chan struct{})}
	batch, _ := json.Marshal([]any{gd2414ToolCall(1, "tape_run", map[string]any{"tape_yaml": "version: 2\nname: " + secret + "\ntarget: " + upstream.URL + "\nassertions: [{name: ordinary, http_get: /, json_eq: {value: " + secret + "}}]\n"})})
	s := NewServer(bytes.NewReader(batch), w, Options{})
	s.bus = telemetry.New()
	s.setProxy(proxy.New(nil, fault.Config{}, s.bus))
	s.p.SetOptions(proxy.Options{SigningEnabled: true})
	done := make(chan error, 1)
	go func() { done <- s.Serve() }()
	<-w.started
	t.Setenv("GD2418_BATCH", secret)
	(signing.Config{SecretEnv: "GD2418_BATCH"}).ObserveSecret(s.p.SigningSensitive())
	close(w.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if strings.Contains(w.out.String(), secret) || strings.Contains(w.out.String(), upstream.URL) {
		t.Fatalf("tape input disclosed: %s", w.out.String())
	}
	var replies []struct {
		Result struct {
			Content []struct {
				Text string `json:"text"`
			} `json:"content"`
			StructuredContent map[string]any `json:"structuredContent"`
			IsError           bool           `json:"isError"`
		} `json:"result"`
	}
	if err := json.Unmarshal(w.out.Bytes(), &replies); err != nil || len(replies) != 1 {
		t.Fatalf("invalid response: %s (%v)", w.out.String(), err)
	}
	result := replies[0].Result
	var content map[string]any
	if len(result.Content) != 1 || json.Unmarshal([]byte(result.Content[0].Text), &content) != nil {
		t.Fatalf("invalid content: %s", w.out.String())
	}
	for _, value := range []map[string]any{content, result.StructuredContent} {
		summary, ok := value["summary"].(map[string]any)
		if !ok || summary["assertions_failed"] != float64(1) || value["ok"] != false {
			t.Fatalf("missing failure status: %#v", value)
		}
	}
	if result.IsError {
		t.Fatalf("assertion mismatch unexpectedly marked tool error: %s", w.out.String())
	}
}

func TestGD2418GuardedTapePublicationDoesNotMutate(t *testing.T) {
	secret := "fixture-" + "private-value"
	original := map[string]any{
		"tape": secret, "target": secret, "ok": false, "exit_code": 1,
		"assertions": []any{map[string]any{"name": secret, "passed": false, "failures": []string{secret}}},
		"summary":    map[string]any{"assertions_failed": 1, "faults_triggered": uint64(2)},
		"error":      map[string]string{"code": secret, "message": secret},
	}
	before, err := json.Marshal(original)
	if err != nil {
		t.Fatal(err)
	}
	safe := true
	data, err := json.Marshal(guardedTapePublication{publication: tapePublication{value: original}, safe: &safe})
	if err != nil {
		t.Fatal(err)
	}
	after, err := json.Marshal(original)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("original changed: %s (%v)", after, err)
	}
	if bytes.Contains(data, []byte(secret)) {
		t.Fatalf("input disclosed: %s", data)
	}
	var result struct {
		IsError bool `json:"isError"`
		Content []struct {
			Text string `json:"text"`
		} `json:"content"`
		StructuredContent map[string]any `json:"structuredContent"`
	}
	if err := json.Unmarshal(data, &result); err != nil || !result.IsError || len(result.Content) != 1 {
		t.Fatalf("invalid error result: %s (%v)", data, err)
	}
	var content map[string]any
	if err := json.Unmarshal([]byte(result.Content[0].Text), &content); err != nil {
		t.Fatal(err)
	}
	for _, value := range []map[string]any{content, result.StructuredContent} {
		summary, ok := value["summary"].(map[string]any)
		if !ok || summary["faults_triggered"] != float64(2) || value["ok"] != false {
			t.Fatalf("missing status: %#v", value)
		}
	}
}

func TestGD2418UnsignedTapeBatchPreservesLabels(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	batch, err := json.Marshal([]any{gd2414ToolCall(1, "tape_run", map[string]any{"tape_yaml": "version: 2\nname: ordinary-tape\ntarget: " + upstream.URL + "\nassertions: [{name: ordinary-assertion, http_get: /, expect_status: 204}]\n"})})
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := NewServer(bytes.NewReader(batch), &out, Options{}).Serve(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "ordinary-tape") || !strings.Contains(out.String(), "ordinary-assertion") {
		t.Fatalf("unsigned labels omitted: %s", out.String())
	}
}

func TestGD2418ExportStaleSnapshotDoesNotReplaceFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "out.yaml")
	if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	s := NewServer(nil, nil, Options{Workdir: dir})
	s.bus = telemetry.New()
	s.setProxy(proxy.New(nil, fault.Config{}, s.bus))
	defer s.stop()
	snapshot := s.tapeRegistry()
	t.Setenv("GD2418_EXPORT", "fixture-"+"export-key")
	(signing.Config{SecretEnv: "GD2418_EXPORT"}).ObserveSecret(s.p.SigningSensitive())
	if err := s.writeTape(path, []byte("replacement"), snapshot); err == nil {
		t.Fatal("stale export committed")
	}
	data, err := os.ReadFile(path)
	if err != nil || string(data) != "original" {
		t.Fatalf("destination changed: %q (%v)", data, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("temporary file retained: %v (%v)", entries, err)
	}
}

func TestGD2418InactiveRegistryFencedDuringPipeWrite(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	input, err := json.Marshal([]any{
		gd2414ToolCall(1, "wire_events", map[string]any{"limit": 100}),
		gd2414ToolCall(2, "wire_events", map[string]any{"limit": 100}),
	})
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(bytes.NewReader(input), w, Options{})
	s.bus = telemetry.New()
	s.setProxy(proxy.New(nil, fault.Config{}, s.bus))
	for i := range 100 {
		s.bus.Publish("http_req", map[string]any{"path": "/ordinary/" + strings.Repeat("x", 240), "seq": i})
	}
	registry := s.p.SigningSensitive()
	done := make(chan error, 1)
	go func() { done <- s.Serve() }()
	reader := bufio.NewReader(r)
	if _, err := reader.Peek(1); err != nil {
		t.Fatal(err)
	}
	registered := make(chan struct{})
	go func() {
		registry.ObserveHeader(map[string][]string{"Stripe-Signature": {"v1=" + strings.Repeat("ab", 32)}})
		close(registered)
	}()
	select {
	case <-registered:
		t.Fatal("first signing material registered during publication")
	case <-time.After(100 * time.Millisecond):
	}
	line, err := reader.ReadBytes('\n')
	if err != nil || !json.Valid(line) || !bytes.Contains(line, []byte("/ordinary/")) {
		t.Fatalf("incomplete unsigned line: %d bytes, %v", len(line), err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	select {
	case <-registered:
	case <-time.After(5 * time.Second):
		t.Fatal("registry fence did not release")
	}
}
