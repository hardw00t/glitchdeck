package ui

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/demo"
	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestGD248_T2_LocationFragments(t *testing.T) {
	var r recorder
	r.start(0, 0, fault.Config{})
	r.request(proxy.Record{Seq: 1, Method: "GET", Path: "/"})
	r.shouldCaptureResponse(1)
	secret := strings.Repeat("z", 24)
	r.response(proxy.ResponseRecord{Seq: 1, Status: 302, Header: http.Header{
		"Location":         {"/next?token=" + secret + "&ok=1#access_token=" + secret + "&keep=yes"},
		"Content-Location": {"/next#route?%53ig=" + secret + "&keep=yes"},
	}})
	h := r.entries[0].cassette.Response.Headers
	if strings.Contains(h["Location"], secret) || strings.Contains(h["Content-Location"], secret) || h["Location"] != "/next?token=REDACTED&ok=1#access_token=REDACTED&keep=yes" || h["Content-Location"] != "/next#route?%53ig=REDACTED&keep=yes" {
		t.Fatal("location fragment screening failed")
	}
}

func TestGD248_T10_WaitedStreamScreensCredentialsAndRegistryChanges(t *testing.T) {
	credential := "npm_" + strings.Repeat("a", 36)
	for _, mode := range []string{"credential", "registered", "registry", "revision", "report", "safe"} {
		t.Run(mode, func(t *testing.T) {
			entered, release := make(chan struct{}), make(chan struct{})
			text := "ordinary output"
			if mode == "credential" {
				text = credential
			}
			if mode == "registered" {
				text = strings.Repeat("c8", 32)
			}
			var p *proxy.Proxy
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/api/chat/stream" {
					if mode == "report" {
						p.Reset()
					}
					return
				}
				w.Header().Set("Content-Type", "text/event-stream")
				close(entered)
				<-release
				mid := len(text) / 2
				fmt.Fprintf(w, "data: {\"choices\":[{\"delta\":{\"content\":%q}}]}\n\ndata: {\"choices\":[{\"delta\":{\"content\":%q}}]}\n\ndata: [DONE]\n\n", text[:mid], text[mid:])
			}))
			defer up.Close()
			target, _ := proxy.ParseTarget(up.URL)
			p = proxy.New(target, fault.Config{}, nil)
			defer p.Close()
			if mode == "registered" {
				p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + text}})
			}
			c := &control{Options: Options{Listen: up.Listener.Addr().String(), DemoURL: up.URL}, p: p, client: up.Client(), bus: telemetry.New(), streamSlots: make(chan struct{}, 4)}
			done := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				w := httptest.NewRecorder()
				c.demoStream(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"wait":true,"tokens":2,"token_ms":0}`)))
				done <- w
			}()
			<-entered
			if mode == "revision" {
				p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + strings.Repeat("a7", 32)}})
			}
			if mode == "registry" {
				p.Reset()
			}
			close(release)
			w := <-done
			if w.Code != http.StatusOK {
				t.Fatal("stream request failed")
			}
			if mode == "safe" {
				if !strings.Contains(w.Body.String(), text) {
					t.Fatal("safe stream text lost")
				}
			} else if strings.Contains(w.Body.String(), text) {
				t.Fatal("stream text was not suppressed")
			}
		})
	}
}

func TestGD248_T11_GRPCScreensCredentialPatterns(t *testing.T) {
	credential := "npm_" + strings.Repeat("b", 36)
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Grpc-Status", "13")
		w.Header().Set("Grpc-Message", url.PathEscape("failure "+credential))
	}))
	up.Config.Protocols = demo.Protocols()
	up.Start()
	defer up.Close()
	p, _, _ := signingReviewRecorder(t, "preserve", func(http.ResponseWriter, *http.Request) {})
	c := &control{Options: Options{Listen: up.Listener.Addr().String(), DemoURL: up.URL}, p: p}
	w := httptest.NewRecorder()
	c.demoGRPC(w, httptest.NewRequest(http.MethodPost, "/", nil))
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), credential) || !strings.Contains(w.Body.String(), "REDACTED") {
		t.Fatal("gRPC credential was not screened")
	}
}
