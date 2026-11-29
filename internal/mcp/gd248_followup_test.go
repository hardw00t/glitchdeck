package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestGD248U10InlineTapeNameScreensLiveRegistry(t *testing.T) {
	s := NewServer(nil, nil, Options{})
	target, err := proxy.ParseTarget("http://127.0.0.1:1")
	if err != nil {
		t.Fatal("could not parse fixture target")
	}
	s.p = proxy.New(target, fault.Config{}, telemetry.New())
	defer s.p.Close()
	old := strings.Repeat("a1", 32)
	current := strings.Repeat("b2", 32)
	s.p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + old}})
	for _, name := range []string{old, current, "ordinary-name"} {
		raw, _ := json.Marshal(map[string]string{"tape_yaml": "version: 2\ntarget: demo\nname: " + name + "\n"})
		run, result, problem := s.prepareTapeRun(raw)
		if problem != nil || result != nil || run == nil {
			t.Fatal("could not prepare tape")
		}
		if name == old {
			s.p.Reset()
			s.p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + current}})
		}
		result = run(context.Background())
		want := "[redacted]"
		if name == "ordinary-name" {
			want = name
		}
		if result["error"] != nil || result["tape"] != want {
			t.Fatal("inline tape name was not screened against live registry")
		}
	}
}
