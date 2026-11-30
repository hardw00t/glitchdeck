package ui

import (
	"fmt"
	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"net/http"
	"testing"
)

func TestGD248FollowupLocationFragmentTokens(t *testing.T) {
	var r recorder
	r.start(0, 0, fault.Config{})
	r.request(proxy.Record{Seq: 1, Method: "GET", Path: "/"})
	r.shouldCaptureResponse(1)
	r.response(proxy.ResponseRecord{Seq: 1, Status: 302, Header: http.Header{
		"Location":         {"/next?id_token=query#id_token=one&access_token=two&refresh_token=three&keep=yes"},
		"Content-Location": {"/next?refresh_token=query#route?id_token=one&access_token=two&refresh_token=three&keep=yes"},
	}})
	h := r.entries[0].cassette.Response.Headers
	if h["Location"] != "/next?id_token=REDACTED#id_token=REDACTED&access_token=REDACTED&refresh_token=REDACTED&keep=yes" ||
		h["Content-Location"] != "/next?refresh_token=REDACTED#route?id_token=REDACTED&access_token=REDACTED&refresh_token=REDACTED&keep=yes" {
		t.Fatal("location fragment token screening failed")
	}
}

func TestGD248FollowupGRPCQuotedError(t *testing.T) {
	p, _, _ := signingReviewRecorder(t, "preserve", func(http.ResponseWriter, *http.Request) {})
	c := &control{p: p}
	registry := p.SigningSensitive()
	credential := "synthetic\ncredential"
	t.Setenv("GD248_FOLLOWUP_SECRET", credential)
	(signing.Config{SecretEnv: "GD248_FOLLOWUP_SECRET"}).ObserveSecret(registry)
	_, revision := registry.State()
	result := map[string]any{"grpc_message": "", "h2_error": fmt.Sprintf("http2: server sent GOAWAY: debug=%q", credential)}
	c.screenDemoGRPCResult(result, registry, revision)
	if result["h2_error"] != "REDACTED" {
		t.Fatal("quoted gRPC transport error was not screened")
	}
}
