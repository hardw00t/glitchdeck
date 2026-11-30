package proxy

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestPreviewMetadataSurvivesHistoryAndRotation(t *testing.T) {
	bus := telemetry.New()
	p, endpoint := previewTestProxy(t, bus)
	digest := strings.Repeat("d", 32) + strings.Repeat("e", 32)
	_, ch, cancel := bus.Subscribe()
	defer cancel()
	contentType := "text/plain; note=" + strings.Repeat("x", 256) + "; charset=utf-16le"
	publishTestUpload(t, p, endpoint, contentType, "opaque")
	select {
	case event := <-ch:
		if previewIn(t, event) != "" {
			t.Fatal("unscannable preview reached live subscriber")
		}
		p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + digest}})
		if previewIn(t, bus.Filter(event)) != "" {
			t.Fatal("subscriber read used clipped display headers")
		}
	default:
		t.Fatal("missing upload event")
	}
	for _, e := range bus.History(0) {
		if previewIn(t, e) != "" {
			t.Fatal("unsafe preview survived filtering")
		}
	}
	p.resetSigningRegistry()
	for _, event := range bus.History(0) {
		if previewIn(t, event) != "" {
			t.Fatal("unsafe preview survived filter rotation")
		}
	}
}

func TestFormPreviewSafety(t *testing.T) {
	bus := telemetry.New()
	p, endpoint := previewTestProxy(t, bus)
	digest := strings.Repeat("a", 32) + strings.Repeat("b", 32)
	const media = "application/x-www-form-urlencoded"
	publishTestUpload(t, p, endpoint, media, "key=%61"+digest[1:]+"&malformed=%"+"zz")
	p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + digest}})
	if events := bus.History(0); len(events) != 1 || previewIn(t, events[0]) != "" {
		t.Fatal("late screening kept a malformed form preview")
	}
	for _, body := range []string{"malformed=%" + "zz", "%61" + digest[1:] + "=value", "x=ordinary;y=ignored", "x=plain+value"} {
		publishTestUpload(t, p, endpoint, media, body)
		events := bus.History(1)
		want := ""
		if body == "x=plain+value" {
			want = body
		}
		if len(events) != 1 || previewIn(t, events[0]) != want {
			t.Fatal("unexpected protected form preview")
		}
	}
}

func previewTestProxy(t *testing.T, bus *telemetry.Bus) (*Proxy, string) {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(upstream.Close)
	target, _ := url.Parse(upstream.URL)
	p := New(target, fault.Config{}, bus)
	t.Cleanup(p.Close)
	server := httptest.NewServer(p)
	t.Cleanup(server.Close)
	return p, server.URL
}

func publishTestUpload(t *testing.T, p *Proxy, endpoint, contentType, body string) {
	t.Helper()
	request, err := http.NewRequestWithContext(t.Context(), http.MethodPost, endpoint, strings.NewReader(body))
	if err != nil {
		t.Fatal("test request failed")
	}
	request.Header.Set("Content-Type", contentType)
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		t.Fatal("test upload failed")
	}
	response.Body.Close()
	if response.StatusCode != http.StatusNoContent || p.Wait(t.Context()) != nil {
		t.Fatal("test upload failed")
	}
}

func previewIn(t *testing.T, event telemetry.Event) string {
	t.Helper()
	var data struct {
		Preview string `json:"body_snippet"`
	}
	if json.Unmarshal(event.Data, &data) != nil {
		t.Fatal("invalid preview event")
	}
	return data.Preview
}
