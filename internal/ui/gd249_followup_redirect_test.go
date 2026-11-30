package ui

import (
	"net/http"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
)

func TestGD249FollowupRequestRedirectHeaders(t *testing.T) {
	var r recorder
	r.start(0, 0, fault.Config{})
	r.request(proxy.Record{Seq: 1, Method: "GET", Path: "/", Header: http.Header{
		"Location":         {"http://user:fake-password@192.0.2.1/next?id_token=fake-id#refresh_token=fake-refresh", "///user:fake-password@192.0.2.1/"},
		"Content-Location": {"/safe?refresh_token=fake-refresh#route?id_token=fake-id", "/\\user:fake-password@192.0.2.1/"},
	}})
	h := r.entries[0].http.Headers
	if h["Location"] != "http://192.0.2.1/next?id_token=REDACTED#refresh_token=REDACTED" || h["Content-Location"] != "/safe?refresh_token=REDACTED#route?id_token=REDACTED" {
		t.Fatal("request redirect headers were not screened")
	}
}

func TestGD249FollowupResponseAmbiguousRedirects(t *testing.T) {
	var r recorder
	r.start(0, 0, fault.Config{})
	r.request(proxy.Record{Seq: 1, Method: "GET", Path: "/"})
	r.shouldCaptureResponse(1)
	r.response(proxy.ResponseRecord{Seq: 1, Status: http.StatusFound, Header: http.Header{
		"Location":         {"https:////user:fake-password@192.0.2.1/", " ///user:fake-password@192.0.2.1/", "/safe?id_token=fake-id#refresh_token=fake-refresh"},
		"Content-Location": {"///user:fake-password@192.0.2.1/", "//user:fake-password@192.0.2.1/next#route?id_token=fake-id"},
	}})
	h := r.entries[0].cassette.Response.Headers
	if h["Location"] != "/safe?id_token=REDACTED#refresh_token=REDACTED" || h["Content-Location"] != "//192.0.2.1/next#route?id_token=REDACTED" {
		t.Fatal("response redirect headers were not screened")
	}
}
