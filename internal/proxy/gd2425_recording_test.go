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

func TestGD2425RecorderOmitsAuthorizationSuffix(t *testing.T) {
	p := proxy.New(nil, fault.Config{}, nil)
	defer p.Close()
	p.SetOptions(proxy.Options{CassetteUpstream: (tape.Tape{Cassettes: []tape.Cassette{cassette("GET", "/")}}).CassetteUpstream()})
	recording := ui.NewRecorder()
	recording.Start(p)
	req := httptest.NewRequest("GET", "/", nil)
	req.Host = "127.0.0.1"
	req.Header.Set("X-Emby-Authorization", `MediaBrowser Token="`+"opaque-"+`fixture"`)
	req.Header.Set("X-Custom-Authorization", "fixture-"+"credential")
	req.Header.Set("Accept", "application/json")
	p.ServeHTTP(httptest.NewRecorder(), req)
	recording.Stop()
	out, err := recording.Export("fixture")
	if err != nil || len(out.Script) != 1 || out.Script[0].HTTP.Headers["Accept"] != "application/json" {
		t.Fatalf("expected the recorded request and its ordinary header: %v", err)
	}
	for name := range out.Script[0].HTTP.Headers {
		if strings.HasSuffix(strings.ToLower(name), "-authorization") {
			t.Errorf("recording retained header %s", name)
		}
	}
}
