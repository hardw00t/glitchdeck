package telemetry

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestFilterRotationInvalidatesHeldEvents(t *testing.T) {
	b := New()
	first := strings.Repeat("b2", 32)
	second := strings.Repeat("c3", 32)
	filter := func(value string) func(json.RawMessage) json.RawMessage {
		return func(data json.RawMessage) json.RawMessage {
			if bytes.Contains(data, []byte(value)) {
				return json.RawMessage("null")
			}
			return data
		}
	}
	registered := false
	b.SetDataFilter(func(data json.RawMessage) json.RawMessage {
		if registered {
			return filter(first)(data)
		}
		return data
	})
	_, ch, done := b.Subscribe()
	defer done()
	b.Publish("http_req", map[string]string{"path": "/" + first})
	held := <-ch
	history := b.History(1)[0]
	registered = true
	b.SetDataFilter(filter(second))
	for _, event := range []Event{held, history} {
		if safe := b.Filter(event); bytes.Contains(safe.Data, []byte(first)) {
			t.Fatal("filter rotation exposed an outstanding event")
		}
	}
	b.Publish("http_req", map[string]string{"path": "/" + second})
	if safe := b.Filter(<-ch); bytes.Contains(safe.Data, []byte(second)) {
		t.Fatal("current filter did not protect a new event")
	}
}
