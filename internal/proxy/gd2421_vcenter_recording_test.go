package proxy_test

import (
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/tape"
	"github.com/hardw00t/glitchdeck/internal/ui"
)

func TestGD2421VCenterSessionHeaderRecording(t *testing.T) {
	const name = "Vmware-Api-Session-Id"
	secret := "opaque-" + "fixture-session"
	p := proxy.New(nil, fault.Config{}, nil)
	defer p.Close()
	p.SetOptions(proxy.Options{CassetteUpstream: (tape.Tape{Cassettes: []tape.Cassette{cassette("GET", "/")}}).CassetteUpstream()})
	recording := ui.NewRecorder()
	recording.Start(p)
	req := httptest.NewRequest("GET", "/", nil)
	req.Host = "127.0.0.1"
	req.Header.Set(name, secret)
	req.Header.Set("Accept", "application/json")
	p.ServeHTTP(httptest.NewRecorder(), req)
	recording.Stop()
	out, err := recording.Export("fixture")
	if err != nil || len(out.Script) != 1 || out.Script[0].HTTP.Headers["Accept"] != "application/json" {
		t.Fatalf("expected a complete request with its ordinary header: %v", err)
	}
	for header := range out.Script[0].HTTP.Headers {
		if strings.EqualFold(header, name) {
			t.Error("recording retained the session header")
		}
	}
}

func TestGD2421VCenterSessionHeaderExport(t *testing.T) {
	const name = "Vmware-Api-Session-Id"
	input := tape.Tape{Script: []tape.Step{{HTTP: &tape.HTTP{Headers: map[string]string{name: "opaque-" + "fixture-session"}}}}}
	if _, err := tape.PrepareExport(input, false); err == nil {
		t.Error("unredacted export accepted the session header")
	}
	out, err := tape.PrepareExport(input, true)
	if err != nil || out.Script[0].HTTP.Headers[name] != "REDACTED" {
		t.Errorf("session header was not redacted on export: %v", err)
	}
}
