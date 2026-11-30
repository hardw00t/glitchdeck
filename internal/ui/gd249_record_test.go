package ui

import (
	"net/http"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
)

func TestGD249RedirectUserinfo(t *testing.T) {
	var r recorder
	r.start(0, 0, fault.Config{})
	r.request(proxy.Record{Seq: 1, Method: "GET", Path: "/"})
	r.shouldCaptureResponse(1)
	r.response(proxy.ResponseRecord{Seq: 1, Status: 302, Header: http.Header{
		"Location":         {"http://user:fake-password@192.0.2.1/next?token=fake-token&keep=yes#id_token=fake-id"},
		"Content-Location": {"//user:fake-password@192.0.2.1/next#route?sig=fake-signature"},
	}})
	h := r.entries[0].cassette.Response.Headers
	if h["Location"] != "http://192.0.2.1/next?token=REDACTED&keep=yes#id_token=REDACTED" || h["Content-Location"] != "//192.0.2.1/next#route?sig=REDACTED" {
		t.Fatal("redirect screening failed")
	}
}

func TestGD249RecordedQueryTokenNames(t *testing.T) {
	if RedactQuery("/next?%69d_token=fake-id&REFRESH_TOKEN=fake-refresh&keep=yes") != "/next?%69d_token=REDACTED&REFRESH_TOKEN=REDACTED&keep=yes" {
		t.Fatal("query token names were not screened")
	}
}

func TestGD249RecordingDropsRegistryHeaders(t *testing.T) {
	headers := http.Header{
		"X-Registry-Auth":   {"fake-registry-auth"},
		"X-Registry-Config": {"fake-registry-config"},
		"X-Ordinary":        {"ordinary"},
	}
	var r recorder
	r.start(0, 0, fault.Config{})
	r.request(proxy.Record{Seq: 1, Method: "GET", Path: "/", Header: headers})
	r.shouldCaptureResponse(1)
	r.response(proxy.ResponseRecord{Seq: 1, Status: 200, Header: headers})
	for _, h := range []map[string]string{r.entries[0].http.Headers, r.entries[0].cassette.Response.Headers} {
		if len(h) != 1 || h["X-Ordinary"] != "ordinary" {
			t.Fatal("recording did not strip registry credential headers")
		}
	}
}
