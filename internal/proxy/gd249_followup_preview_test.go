package proxy

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func gd249FollowupSnippet(t *testing.T, media, body string) *string {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
	}))
	defer upstream.Close()
	target, _ := url.Parse(upstream.URL)
	bus := telemetry.New()
	p := New(target, fault.Config{}, bus)
	defer p.Close()
	server := httptest.NewServer(p)
	defer server.Close()
	resp, err := server.Client().Post(server.URL+"/upload", media, strings.NewReader(body))
	if err != nil {
		t.Fatal("posting request failed")
	}
	resp.Body.Close()
	if p.Wait(t.Context()) != nil {
		t.Fatal("waiting for proxy failed")
	}
	events := bus.History(0)
	var fields struct {
		Snippet *string `json:"body_snippet"`
	}
	if len(events) != 1 || json.Unmarshal(events[0].Data, &fields) != nil {
		t.Fatal("missing HTTP event")
	}
	return fields.Snippet
}

func TestGD249FollowupUnscannableUnsignedSnippet(t *testing.T) {
	var body strings.Builder
	for _, c := range []byte(`C:\tmp\npm_` + strings.Repeat("z", 36)) {
		body.WriteByte(c)
		body.WriteByte(0)
	}
	for _, media := range []string{"text/plain; charset=utf-16le", "text/plain"} {
		if gd249FollowupSnippet(t, media, body.String()) != nil {
			t.Fatal("retained an unscannable body snippet")
		}
	}
	if gd249FollowupSnippet(t, "text/plain", "\xffordinary") != nil {
		t.Fatal("retained a non-UTF-8 body snippet")
	}
}

func TestGD249FollowupGRPCRequestURIScreening(t *testing.T) {
	bus := telemetry.New()
	p := New(nil, fault.Config{}, bus)
	defer p.Close()
	credential := "npm_" + strings.Repeat("z", 36)
	for i, tc := range []struct {
		uri, service, method string
	}{
		{"/pkg.Service/Call?access_token=fake-token", "pkg.Service", "Call"},
		{"/%6e" + credential[1:] + "/Call", "", ""},
		{"/pkg.Service/Call?value=%6e" + credential[1:], "", ""},
	} {
		r := httptest.NewRequest(http.MethodPost, tc.uri, nil)
		p.grpcEvent(0, 1, r, http.StatusOK, nil, "proxy", "", "", "", "", "", false, 0, 0, time.Now(), 0)
		events := bus.History(1)
		var fields struct{ Service, Method string }
		if len(events) != 1 || json.Unmarshal(events[0].Data, &fields) != nil || fields.Service != tc.service || fields.Method != tc.method {
			t.Errorf("incorrect gRPC projection in case %d", i)
		}
	}
	digest := strings.Repeat("a", 64)
	p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v" + "1=" + digest}})
	r := httptest.NewRequest(http.MethodPost, "/pkg.Service/Call?value=%61"+digest[1:], nil)
	p.grpcEvent(0, 1, r, http.StatusOK, nil, "proxy", "", "", "", "", "", false, 0, 0, time.Now(), 0)
	events := bus.History(1)
	var fields struct{ Service, Method string }
	if len(events) != 1 || json.Unmarshal(events[0].Data, &fields) != nil || fields.Service != "" || fields.Method != "" {
		t.Error("gRPC projection ignored registered credentials in the URI")
	}
}

func TestGD249FollowupBase64JSONPreviewBOM(t *testing.T) {
	bus := telemetry.New()
	p := New(nil, fault.Config{}, bus)
	defer p.Close()
	for i, body := range []string{
		`{"value":"\u006epm_` + strings.Repeat("z", 36) + `"}`,
		`{"value":"\u006eormal"}`,
	} {
		encoded := base64.StdEncoding.EncodeToString([]byte("\ufeff" + body))
		p.publishPreview(0, map[string]any{"body_snippet": encoded}, true, false, 0)
		events := bus.History(1)
		var fields map[string]json.RawMessage
		if len(events) != 1 || json.Unmarshal(events[0].Data, &fields) != nil || (fields["body_snippet"] != nil) != (i == 1) {
			t.Errorf("incorrect BOM-prefixed JSON snippet retention in case %d", i)
		}
	}
}

func TestGD249FollowupExpandedEventLimit(t *testing.T) {
	bus := telemetry.New()
	p := New(nil, fault.Config{}, bus)
	defer p.Close()
	_, live, unsubscribe := bus.Subscribe()
	defer unsubscribe()
	var observed bool
	bus.SetObserver(func(e telemetry.Event) {
		observed = true
		if len(e.Data)+len(e.Type) > 64<<10 {
			t.Error("observer received oversized filtered event")
		}
	})
	bus.Publish("http_req", map[string]string{"path": "/?" + strings.Repeat("key=&", 5000)})
	for _, e := range bus.History(0) {
		if len(e.Data)+len(e.Type) > 64<<10 {
			t.Error("history retained oversized filtered event")
		}
	}
	select {
	case e := <-live:
		if len(e.Data)+len(e.Type) > 64<<10 {
			t.Error("subscriber received oversized filtered event")
		}
	default:
	}
	observed = false
	bus.Publish("http_req", map[string]string{"path": "/ordinary"})
	if !observed {
		t.Error("observer did not receive an ordinary event")
	}
}

func TestGD249FollowupPlainTextPreviewBackslashes(t *testing.T) {
	const path = `C:\Windows\Temp\example.txt`
	if got := gd249FollowupSnippet(t, "text/plain; charset=utf-8", path); got == nil || *got != path {
		t.Error("safe plain-text path was not retained")
	}
	for _, media := range []string{"application/json", "text/plain"} {
		if got := gd249FollowupSnippet(t, media, `{"value":"\u006`); got != nil {
			t.Error("malformed JSON-looking text was retained")
		}
	}
}
