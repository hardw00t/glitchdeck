package proxy

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestGD248_T9_HistoryScreensCompressedPreview(t *testing.T) {
	digest := strings.Repeat("01abcd23", 8)
	bus := telemetry.New()
	p := New(nil, fault.Config{}, bus)
	defer p.Close()
	p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"t=1,v" + "1=" + digest}})

	encodedDigest := base64.StdEncoding.EncodeToString([]byte(digest))
	for i, payload := range []string{digest, "ordinary content", "incomplete stream", `{"nested":"` + encodedDigest + `"}`} {
		var compressed bytes.Buffer
		writer := gzip.NewWriter(&compressed)
		_, _ = writer.Write([]byte(payload))
		if writer.Close() != nil {
			t.Fatal("compressing fixture failed")
		}
		raw := compressed.Bytes()
		if i == 2 {
			raw = raw[:5]
		}
		body := `{"value":"ordinary prefix ` + base64.StdEncoding.EncodeToString(raw) + `"}`
		p.publishPreview(0, map[string]any{"body_snippet": body}, true, false, 0)
	}
	events := bus.History(0)
	if len(events) != 4 {
		t.Fatal("history lost request events")
	}
	for i, event := range events {
		var fields map[string]json.RawMessage
		if json.Unmarshal(event.Data, &fields) != nil {
			t.Fatal("invalid history event")
		}
		if _, present := fields["body_snippet"]; present != (i == 1) {
			t.Errorf("incorrect preview retention for case %d", i)
		}
	}
}
