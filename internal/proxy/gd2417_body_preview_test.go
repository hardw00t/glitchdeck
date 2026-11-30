package proxy

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestGD2417HTTPBodyPreviewOpaqueBearer(t *testing.T) {
	header := "Proxy-Authorization: Bearer " + "opaque-fixture"
	quoted, err := json.Marshal("progress\r" + header)
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{
		header, string(quoted), base64.StdEncoding.EncodeToString([]byte(header)),
		"Authorization%3A%20Bearer%20" + "opaque-fixture",
		base64.StdEncoding.EncodeToString([]byte("\xff\r" + header)),
	} {
		if safeMediaBodyPreview(nil, body, false, true, false, false) {
			t.Errorf("HTTP preview retained a credential in %q", body)
		}
	}
	if !safeBodyPreview(nil, "Authorization: not present", false) {
		t.Fatal("ordinary HTTP preview was omitted")
	}
}

func TestGD2417SessionPathHistoryDoesNotChangeWire(t *testing.T) {
	requestURI := "/path;%6Asessionid=" + "fixture-session" + "?view=1"
	received := make(chan string, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		received <- r.RequestURI
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	target, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	bus := telemetry.New()
	p := New(target, fault.Config{}, bus)
	defer p.Close()
	server := httptest.NewServer(p)
	defer server.Close()
	resp, err := server.Client().Get(server.URL + requestURI)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("proxy status %d", resp.StatusCode)
	}
	select {
	case got := <-received:
		if got != requestURI {
			t.Errorf("forwarded request URI = %q, want %q", got, requestURI)
		}
	default:
		t.Fatal("upstream received no request")
	}
	if err := p.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	events := bus.History(0)
	var event struct{ Path string }
	if len(events) != 1 || json.Unmarshal(events[0].Data, &event) != nil || event.Path != "/path;%6Asessionid=REDACTED?view=1" {
		t.Fatalf("displayed request URI = %q", event.Path)
	}
}
