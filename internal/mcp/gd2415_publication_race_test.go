package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

type gd2415BlockedWriter struct {
	started chan struct{}
	release chan struct{}
	out     bytes.Buffer
}

func (w *gd2415BlockedWriter) Write(p []byte) (int, error) {
	close(w.started)
	<-w.release
	return w.out.Write(p)
}

func TestGD2415WireBlockedWriteDoesNotDiscloseLaterSecret(t *testing.T) {
	secret := strings.Repeat("b2", 32)
	w := &gd2415BlockedWriter{started: make(chan struct{}), release: make(chan struct{})}
	input := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"wire_events","arguments":{}}}` + "\n"
	s := NewServer(strings.NewReader(input), w, Options{})
	s.bus = telemetry.New()
	s.setProxy(proxy.New(nil, fault.Config{}, s.bus))
	s.p.SetOptions(proxy.Options{SigningEnabled: true})
	s.bus.Publish("http_req", map[string]any{"path": "/old/" + secret})
	done := make(chan error, 1)
	go func() { done <- s.Serve() }()
	select {
	case <-w.started:
	case <-time.After(time.Second):
		t.Fatal("write did not start")
	}
	registry := s.p.SigningSensitive()
	_, before := registry.State()
	registry.ObserveHeader(map[string][]string{"Stripe-Signature": {"t=1,v1=" + secret}})
	if _, after := registry.State(); after == before {
		t.Fatal("digest was not registered")
	}
	close(w.release)
	if err := <-done; err != nil && err != io.EOF {
		t.Fatal(err)
	}
	if strings.Contains(w.out.String(), secret) {
		t.Fatal("blocked output disclosed newly registered secret")
	}
}

func TestGD2415FaultBlockedWriteWithholdsIDs(t *testing.T) {
	secret := strings.Repeat("b2", 32)
	w := &gd2415BlockedWriter{started: make(chan struct{}), release: make(chan struct{})}
	input := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fault_clear","arguments":{"rule_ids":[]}}}` + "\n"
	s := NewServer(strings.NewReader(input), w, Options{})
	s.bus = telemetry.New()
	s.setProxy(proxy.New(nil, fault.Config{Rules: []fault.Rule{{ID: secret, Enabled: true, Fault: fault.Fault{Type: "tcp-rst"}}}}, s.bus))
	registry := s.p.SigningSensitive()
	registry.ObserveHeader(map[string][]string{"Stripe-Signature": {"t=1,v1=" + strings.Repeat("a1", 32)}})
	done := make(chan error, 1)
	go func() { done <- s.Serve() }()
	select {
	case <-w.started:
	case <-time.After(time.Second):
		t.Fatal("write did not start")
	}
	registry.ObserveHeader(map[string][]string{"Stripe-Signature": {"t=1,v1=" + secret}})
	close(w.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if strings.Contains(w.out.String(), secret) {
		t.Fatal("blocked fault summary disclosed newly registered digest")
	}
}

func TestGD2415FaultBufferPreservesOrdinaryID(t *testing.T) {
	var out bytes.Buffer
	input := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"fault_clear","arguments":{"rule_ids":[]}}}` + "\n"
	s := NewServer(strings.NewReader(input), &out, Options{})
	s.bus = telemetry.New()
	s.setProxy(proxy.New(nil, fault.Config{Rules: []fault.Rule{{ID: "ordinary-rule", Enabled: true, Fault: fault.Fault{Type: "tcp-rst"}}}}, s.bus))
	if err := s.Serve(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "ordinary-rule") {
		t.Fatal("fenced output lost ordinary ID")
	}
}

func TestGD2415FaultBatchWithLateSigningKey(t *testing.T) {
	for _, name := range []string{"fault_set", "fault_clear"} {
		t.Run(name, func(t *testing.T) {
			secret := "fixture-" + "batch-rule-private"
			t.Setenv("GD2415_FAULT_BATCH_KEY", secret)
			args := json.RawMessage(`{"rules":[{"id":"` + secret + `","enabled":true,"fault":{"type":"tcp-rst"}}]}`)
			if name == "fault_clear" {
				args = json.RawMessage(`{"rule_ids":[]}`)
			}
			batch, _ := json.Marshal([]any{gd2414ToolCall(1, name, args), gd2414ToolCall(2, "fault_set", json.RawMessage(`{"rules":[{"id":"duplicate","enabled":true,"fault":{"type":"dup-webhook","params":{"signing":{"scheme":"stripe","secret_env":"GD2415_FAULT_BATCH_KEY"}}}}]}`))})
			var out bytes.Buffer
			s := NewServer(bytes.NewReader(append(batch, '\n')), &out, Options{})
			s.bus = telemetry.New()
			s.setProxy(proxy.New(nil, fault.Config{Rules: []fault.Rule{{ID: secret, Enabled: true, Fault: fault.Fault{Type: "tcp-rst"}}}}, s.bus))
			prepareLoopbackProxy(t, s.p)
			if err := s.Serve(); err != nil {
				t.Fatal(err)
			}
			var replies []struct {
				Result struct {
					Content    []struct{ Text string }
					Structured json.RawMessage `json:"structuredContent"`
					IsError    bool
				}
			}
			if json.Unmarshal(out.Bytes(), &replies) != nil || len(replies) != 2 || replies[1].Result.IsError {
				t.Fatal(out.String())
			}
			first := replies[0].Result
			if len(first.Content) != 1 || first.Content[0].Text != string(first.Structured) || strings.Contains(out.String(), secret) {
				t.Fatal("stale fault summary disclosed in batch")
			}
		})
	}
}

func TestGD2415WireBufferPreservesOrdinaryPath(t *testing.T) {
	var out bytes.Buffer
	input := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"wire_events","arguments":{}}}` + "\n"
	s := NewServer(strings.NewReader(input), &out, Options{})
	s.bus = telemetry.New()
	s.setProxy(proxy.New(nil, fault.Config{}, s.bus))
	s.bus.Publish("http_req", map[string]any{"path": "/ordinary/path"})
	if err := s.Serve(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "/ordinary/path") {
		t.Fatal("fenced output lost ordinary path")
	}
}

func TestGD2415UnsignedGenericWriterPreservesDetails(t *testing.T) {
	var out bytes.Buffer
	batch, err := json.Marshal([]any{
		gd2414ToolCall(1, "wire_events", map[string]any{}),
		gd2414ToolCall(2, "fault_set", json.RawMessage(`{"rules":[{"id":"ordinary-rule","enabled":true,"fault":{"type":"tcp-rst"}}]}`)),
		gd2414ToolCall(3, "fault_clear", json.RawMessage(`{"rule_ids":[]}`)),
	})
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(bytes.NewReader(append(batch, '\n')), struct{ io.Writer }{&out}, Options{})
	s.bus = telemetry.New()
	s.setProxy(proxy.New(nil, fault.Config{}, s.bus))
	s.bus.Publish("http_req", map[string]any{"path": "/ordinary/path"})
	if err := s.Serve(); err != nil {
		t.Fatal(err)
	}
	var replies []struct {
		Result struct {
			Content    []struct{ Text string }
			Structured json.RawMessage `json:"structuredContent"`
		}
	}
	if json.Unmarshal(out.Bytes(), &replies) != nil || len(replies) != 3 {
		t.Fatalf("invalid batch response: %s", &out)
	}
	for i, want := range []string{`"path":"/ordinary/path"`, `"active_rule_ids":["ordinary-rule"]`, `"active_rule_ids":["ordinary-rule"]`} {
		result := replies[i].Result
		if len(result.Content) != 1 || result.Content[0].Text != string(result.Structured) || !bytes.Contains(result.Structured, []byte(want)) {
			t.Errorf("reply %d lost unsigned details: %s", i, result.Structured)
		}
	}
}

func TestGD2415SignedSlowPipeWritesWholeLine(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	input, err := json.Marshal([]any{
		gd2414ToolCall(1, "wire_events", map[string]any{"limit": 100}),
		gd2414ToolCall(2, "wire_events", map[string]any{"limit": 100}),
		gd2414ToolCall(3, "wire_events", map[string]any{"limit": 100}),
	})
	if err != nil {
		t.Fatal(err)
	}
	s := NewServer(bytes.NewReader(append(input, '\n')), w, Options{})
	s.bus = telemetry.New()
	s.setProxy(proxy.New(nil, fault.Config{}, s.bus))
	s.p.SetOptions(proxy.Options{SigningEnabled: true})
	for i := range 100 {
		s.bus.Publish("http_req", map[string]any{"path": "/slow/" + strings.Repeat("x", 240), "seq": i})
	}
	registry := s.p.SigningSensitive()
	done := make(chan error, 1)
	go func() {
		done <- s.Serve()
		w.Close()
	}()
	reader := bufio.NewReader(r)
	read := make(chan error, 1)
	go func() {
		_, err := reader.Peek(1)
		read <- err
	}()
	select {
	case err := <-read:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reply did not start")
	}
	registered := make(chan struct{})
	go func() {
		registry.ObserveHeader(map[string][]string{"Stripe-Signature": {"t=1,v1=" + strings.Repeat("b2", 32)}})
		close(registered)
	}()
	select {
	case <-registered:
		t.Fatal("registry changed before the signed line was written")
	case err := <-done:
		t.Fatalf("slow pipe interrupted the write: %v", err)
	case <-time.After(400 * time.Millisecond):
	}
	line, err := reader.ReadBytes('\n')
	if err != nil || !json.Valid(line) || !bytes.Contains(line, []byte("/slow/")) {
		t.Fatalf("incomplete guarded JSON-RPC line: %d bytes, %v", len(line), err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("write did not finish")
	}
	select {
	case <-registered:
	case <-time.After(5 * time.Second):
		t.Fatal("registry fence did not release")
	}
}
