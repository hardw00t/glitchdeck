package mcp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestSigningScrubsRetainedWireEvents(t *testing.T) {
	digest := strings.Repeat("b2", 32)
	s := NewServer(strings.NewReader(""), nil, Options{})
	s.bus = telemetry.New()
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer app.Close()
	target, err := proxy.ParseTarget(app.URL)
	if err != nil {
		t.Fatal(err)
	}
	s.p = proxy.New(target, fault.Config{}, s.bus)
	defer s.p.Close()
	for i, path := range []string{"/old/" + digest, "/new"} {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Host = "localhost"
		if i == 1 {
			r.Header.Set("Stripe-Signature", "t=1,v1="+digest)
		}
		s.p.ServeHTTP(httptest.NewRecorder(), r)
	}
	history := s.bus.History(10)
	result, _ := s.call("wire_events", []byte(`{"limit":10}`))
	raw, err := json.Marshal(result)
	if err != nil || len(history) != 2 || !strings.Contains(string(raw), "/new") {
		t.Fatal("expected both retained events")
	}
	if strings.Contains(string(history[0].Data), digest) || strings.Contains(string(raw), digest) {
		t.Fatal("retained event disclosed a subsequently registered digest")
	}
	s.p.Reset()
	for _, event := range s.bus.History(10) {
		if strings.Contains(string(event.Data), digest) {
			t.Fatal("reset exposed an old retained event")
		}
	}
}
