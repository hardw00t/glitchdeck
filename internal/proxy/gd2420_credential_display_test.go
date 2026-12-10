package proxy_test

import (
	"encoding/base64"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
	"github.com/hardw00t/glitchdeck/internal/ui"
)

type gd2420RequestEvent struct {
	Path           string
	RequestHeaders map[string]string `json:"request_headers"`
}

func gd2420Proxy(t *testing.T, upstream http.HandlerFunc) (*proxy.Proxy, *telemetry.Bus) {
	t.Helper()
	server := httptest.NewServer(upstream)
	t.Cleanup(server.Close)
	target, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	bus := telemetry.New()
	p := proxy.New(target, fault.Config{}, bus)
	p.SetOptions(proxy.Options{AllowLoopbackEgress: true})
	t.Cleanup(func() { p.Close() })
	return p, bus
}

func gd2420Send(t *testing.T, p *proxy.Proxy, req *http.Request) {
	t.Helper()
	req.Host = "127.0.0.1"
	res := httptest.NewRecorder()
	p.ServeHTTP(res, req)
	if res.Code != http.StatusNoContent {
		t.Fatalf("proxy status = %d, want 204", res.Code)
	}
	if err := p.Wait(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestGD2420MultipartSigningBoundaryOmittedFromInspector(t *testing.T) {
	const env = "GD2420_FIXTURE_SIGNING_KEY"
	key := strings.Join([]string{"opaque", "multipart", "fixture"}, "-")
	t.Setenv(env, key)
	wire := make(chan string, 1)
	p, bus := gd2420Proxy(t, func(w http.ResponseWriter, r *http.Request) {
		wire <- r.Header.Get("Content-Type")
		w.WriteHeader(http.StatusNoContent)
	})
	(signing.Config{SecretEnv: env}).ObserveSecret(p.SigningSensitive())
	_, live, unsubscribe := bus.Subscribe()
	defer unsubscribe()

	encoded := base64.RawURLEncoding.EncodeToString([]byte(key))
	for _, tc := range []struct {
		name     string
		boundary string
		params   string
		omit     bool
	}{
		{"XX1 encoded boundary", encoded, "", true},
		{"ordinary boundary and charset", "ordinary-boundary", "; charset=UTF-8", false},
		{"YY1 language", "ordinary-boundary", "; note*=utf-8'" + encoded + "'hello", true},
		{"YY1 continuation language", "ordinary-boundary", "; note*0*=utf-8'" + encoded + "'hel; note*1*=lo", true},
		{"ordinary language", "ordinary-boundary", "; note*=utf-8'en-US'hello", false},
		{"YY2 invalid UTF-8", "ordinary-boundary", "; note*=utf-8''%FF" + encoded, true},
		{"valid UTF-8 split across continuations", "ordinary-boundary", "; note*0*=utf-8''%C3; note*1*=%A9", false},
		{"YY3 mixed-case parameter name", "ordinary-boundary", "; " + encoded + "=hello", true},
	} {
		var body strings.Builder
		form := multipart.NewWriter(&body)
		if err := form.SetBoundary(tc.boundary); err != nil {
			t.Fatal(err)
		}
		if err := form.WriteField("message", "hello"); err != nil {
			t.Fatal(err)
		}
		if err := form.Close(); err != nil {
			t.Fatal(err)
		}
		contentType := form.FormDataContentType() + tc.params
		req := httptest.NewRequest(http.MethodPost, "/upload", strings.NewReader(body.String()))
		req.Header.Set("Content-Type", contentType)
		gd2420Send(t, p, req)
		select {
		case got := <-wire:
			if got != contentType {
				t.Error("forwarded Content-Type changed")
			}
		default:
			t.Fatal("upstream received no request")
		}
		check := func(where string, data json.RawMessage) {
			t.Helper()
			var event gd2420RequestEvent
			if err := json.Unmarshal(data, &event); err != nil {
				t.Fatal(err)
			}
			got, present := event.RequestHeaders["Content-Type"]
			if tc.omit && present || !tc.omit && got != contentType {
				t.Errorf("%s, %s: incorrect Content-Type retention (want omission: %t)", tc.name, where, tc.omit)
			}
		}
		select {
		case event := <-live:
			check("live inspector", event.Data)
		default:
			t.Fatal("missing live request event")
		}
		history := bus.History(1)
		if len(history) != 1 {
			t.Fatal("missing request history")
		}
		check("history", history[0].Data)
	}
}

func TestGD2420AuthQueryRedactedFromHistoryAndTape(t *testing.T) {
	secret := strings.Join([]string{"opaque", "database", "fixture"}, "-")
	requestURI := "/data.json?auth=" + secret + "&view=1"
	const redacted = "/data.json?auth=REDACTED&view=1"
	wire := make(chan string, 1)
	p, bus := gd2420Proxy(t, func(w http.ResponseWriter, r *http.Request) {
		wire <- r.RequestURI
		w.WriteHeader(http.StatusNoContent)
	})
	recording := ui.NewRecorder()
	recording.Start(p)
	gd2420Send(t, p, httptest.NewRequest(http.MethodGet, requestURI, nil))
	recording.Stop()
	select {
	case got := <-wire:
		if got != requestURI {
			t.Error("forwarded request URI changed")
		}
	default:
		t.Fatal("upstream received no request")
	}
	history := bus.History(1)
	var event gd2420RequestEvent
	if len(history) != 1 || json.Unmarshal(history[0].Data, &event) != nil || event.Path != redacted {
		t.Error("request history did not redact auth while retaining the ordinary query parameter")
	}
	doc, err := recording.Export("auth query")
	if err != nil {
		t.Fatal(err)
	}
	if len(doc.Script) != 1 || doc.Script[0].HTTP == nil || doc.Script[0].HTTP.Path != redacted {
		t.Error("recorded HTTP step did not redact auth while retaining the ordinary query parameter")
	}
	if len(doc.Cassettes) != 1 || doc.Cassettes[0].Request.Path != "/data.json" {
		t.Error("cassette match path should not contain a query")
	}
}
