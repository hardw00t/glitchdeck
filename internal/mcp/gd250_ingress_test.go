package mcp

import (
	"net"
	"reflect"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
	"github.com/hardw00t/glitchdeck/internal/ui"
)

func prepareLoopbackProxy(t *testing.T, p *proxy.Proxy) {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	if _, err := p.PrepareServe(listener); err != nil {
		t.Fatal(err)
	}
}

func TestGD250MCPRejectsUnsafeResultingConfig(t *testing.T) {
	listener, err := net.Listen("tcp4", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	bus := telemetry.New()
	p := proxy.New(nil, fault.Config{Seed: 13}, bus)
	defer p.Close()
	if _, err := p.PrepareServe(listener); err != nil {
		t.Fatal(err)
	}
	p.SetSeq(2)
	recording := ui.NewRecorder()
	recording.Start(p)
	defer recording.Stop()
	s := &Server{p: p, bus: bus, recording: recording}
	previous := p.Config()
	for _, mode := range []string{"replace", "upsert"} {
		result, paramErr := s.call("fault_set", []byte(`{"mode":"`+mode+`","seed":48,"rules":[{"id":"delivery","enabled":false,"fault":{"type":"dup-webhook","params":{"signing":{"scheme":"stripe","secret_env":"GD250_SIGNING_KEY"}}}}]}`))
		detail, ok := result["error"].(map[string]string)
		if paramErr != nil || !ok || detail["code"] != "INVALID_RULE" {
			t.Fatalf("%s: %v %v", mode, result, paramErr)
		}
		out, err := recording.Export("capture")
		if err != nil || !reflect.DeepEqual(previous, p.Config()) || p.Seq() != 2 || len(out.ConfigChanges) != 0 || len(bus.History(0)) != 0 {
			t.Fatal("rejected update changed live or recorded state")
		}
	}
}
