package proxy

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

// Clipped event and id fields must not survive publication or history reads.
func TestSSEClippedFieldsSigning(t *testing.T) {
	for _, active := range []bool{false, true} {
		for _, field := range []string{"event", "id"} {
			t.Run(field+map[bool]string{false: "_late", true: "_active"}[active], func(t *testing.T) {
				bus := telemetry.New()
				p := New(nil, fault.Config{}, bus)
				t.Cleanup(p.Close)
				activate := func() {
					digest := strings.Repeat("a", 32) + strings.Repeat("b", 32)
					p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + digest}})
				}
				if active {
					activate()
				}
				_, ch, cancel := bus.Subscribe()
				defer cancel()
				long := strings.Repeat("x", 257)
				input := field + ": " + long + "\ndata: ordinary\n\n"
				p.relaySSE(context.Background(), httptest.NewRecorder(), strings.NewReader(input), nil, 1, 1, 0, time.Now(), "")
				event := <-ch
				assert := func(data json.RawMessage) {
					t.Helper()
					var row map[string]any
					if err := json.Unmarshal(data, &row); err != nil {
						t.Fatal(err)
					}
					if _, present := row[field]; present {
						t.Fatalf("clipped %s survived", field)
					}
					if row["preview"] != "ordinary" {
						t.Fatal("preview changed")
					}
					other := "event"
					if field == "event" {
						other = "id"
					}
					if _, ok := row[other]; !ok {
						t.Fatalf("unclipped %s removed", other)
					}
				}
				assert(event.Data)
				if !active {
					activate()
				}
				assert(bus.Filter(event).Data)
				assert(bus.History(0)[0].Data)
			})
		}
	}
}
