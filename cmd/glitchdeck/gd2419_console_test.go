package main

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestGD2419JSONEventsDiscardStaleScreening(t *testing.T) {
	t.Setenv("GD2419_EVENT_KEY", "opaque registry revision marker")
	bus := telemetry.New()
	p := proxy.New(nil, fault.Config{}, bus)
	defer p.Close()
	var changeRevision bool
	bus.SetDataFilter(func(data json.RawMessage) json.RawMessage {
		if changeRevision {
			changeRevision = false
			(signing.Config{SecretEnv: "GD2419_EVENT_KEY"}).ObserveSecret(p.SigningSensitive())
		}
		return data
	})
	_, events, stop := bus.Subscribe()
	bus.Publish("first", "ordinary payload")
	bus.Publish("second", "ordinary payload")
	stop()
	changeRevision = true
	var out bytes.Buffer
	writeJSONEvents(&out, bus, events, p)
	d := json.NewDecoder(&out)
	var gap struct {
		Type    string `json:"type"`
		FirstID uint64 `json:"first_id"`
		LastID  uint64 `json:"last_id"`
	}
	if err := d.Decode(&gap); err != nil || gap.Type != "event_gap" || gap.FirstID != 1 || gap.LastID != 1 {
		t.Fatalf("expected gap for stale event: %+v (%v)", gap, err)
	}
	var current struct {
		Event telemetry.Event `json:"event"`
	}
	if err := d.Decode(&current); err != nil || current.Event.ID != 2 || string(current.Event.Data) != `"ordinary payload"` || d.More() {
		t.Fatalf("expected only the current event: %+v (%v)", current, err)
	}
}
