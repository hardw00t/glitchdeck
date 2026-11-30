package ui

import (
	"net/http"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
)

func TestGD2410WireQueryAndRedirectFragments(t *testing.T) {
	credential := "fake" + "-credential"
	var r recorder
	r.start(0, 0, fault.Config{})
	r.request(proxy.Record{Seq: 1, Method: "GET", Path: "/?token=" + credential + "#suffix&keep=yes", Header: http.Header{
		"Location": {"/next?token=" + credential + "#route?sig=" + credential},
	}})
	r.shouldCaptureResponse(1)
	r.response(proxy.ResponseRecord{Seq: 1, Status: 302, Header: http.Header{
		"Content-Location": {"/next?subscription-key=" + credential + "#route?sig=" + credential},
	}})
	e := r.entries[0]
	if e.http.Path != "/?token=REDACTED&keep=yes" {
		t.Fatalf("wire path = %q", e.http.Path)
	}
	if got := e.http.Headers["Location"]; got != "/next?token=REDACTED#route?sig=REDACTED" {
		t.Fatalf("request location = %q", got)
	}
	if got := e.cassette.Response.Headers["Content-Location"]; got != "/next?subscription-key=REDACTED#route?sig=REDACTED" {
		t.Fatalf("response location = %q", got)
	}
	if got := RedactQuery("/?%73ubscription-key=" + credential + "#suffix"); got != "/?%73ubscription-key=REDACTED" {
		t.Fatalf("subscription query = %q", got)
	}
}
