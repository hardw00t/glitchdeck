package proxy

import (
	"bytes"
	"net/http"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestInspectorMIMEParameterAmbiguity(t *testing.T) {
	digest := strings.Repeat("a", 32) + strings.Repeat("b", 32)
	sensitive := &signing.Sensitive{}
	sensitive.ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + digest}})
	for _, tc := range []struct {
		value string
		safe  bool
	}{
		{"text/plain; note*=utf-8''clean; Note*0*=utf-8''" + digest[:32] + "; note*1*=" + digest[32:], false},
		{"text/plain; note=clean; NOTE*=utf-8''" + digest, false},
		{"text/plain; note*0=clean; note*2=ignored", false},
		{"text/plain; note*0*=utf-8''clean; note*1*=%ZZ", false},
		{"text/plain; note=\"bad\\\"", false},
		{"text/plain; note*0*=utf-8''hello; note*1*=world", true},
		{"ordinary non-mime value", true},
	} {
		if safeInspectorHeader(sensitive, "Content-Type", tc.value) != tc.safe {
			t.Error("unexpected MIME parameter screening result")
		}
	}
	if !safeInspectorHeader(sensitive, "Accept", `text/html; note="hello, world", application/json;q=0.9`) {
		t.Error("unambiguous Accept list was withheld")
	}
	bus := telemetry.New()
	p, endpoint := previewTestProxy(t, bus)
	contentType := "text/plain; note*=utf-8''clean; note*0*=utf-8''" + digest[:32] + "; note*1*=" + digest[32:]
	publishTestUpload(t, p, endpoint, contentType, "ordinary")
	p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + digest}})
	events := bus.History(0)
	if len(events) != 1 || bytes.Contains(events[0].Data, []byte("Content-Type")) {
		t.Error("history retained ambiguous MIME parameters")
	}
	_, live, stop := bus.Subscribe()
	defer stop()
	publishTestUpload(t, p, endpoint, contentType, "ordinary")
	select {
	case event := <-live:
		if event.Type != "http_req" || bytes.Contains(event.Data, []byte("Content-Type")) {
			t.Error("live event retained ambiguous MIME parameters")
		}
	default:
		t.Error("missing live event")
	}
}
