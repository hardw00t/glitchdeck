package ui

import (
	"net/http"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
)

func TestGD2411CaptureOmitsClickHouseKey(t *testing.T) {
	credential := "fake" + "-clickhouse-credential"
	var r recorder
	r.start(0, 0, fault.Config{})
	r.request(proxy.Record{Seq: 1, Method: "GET", Path: "/", Header: http.Header{
		"x-CLICKHOUSE-key": {credential}, "X-Ordinary": {"request"},
	}})
	r.shouldCaptureResponse(1)
	r.response(proxy.ResponseRecord{Seq: 1, Status: http.StatusOK, Header: http.Header{
		"X-ClickHouse-Key": {credential}, "X-Ordinary": {"response"},
	}})
	for _, tc := range []struct {
		headers map[string]string
		want    string
	}{{r.entries[0].http.Headers, "request"}, {r.entries[0].cassette.Response.Headers, "response"}} {
		if len(tc.headers) != 1 || tc.headers["X-Ordinary"] != tc.want {
			t.Errorf("captured headers = %v", tc.headers)
		}
	}
}

func TestGD2411CaptureOmitsFunctionsKey(t *testing.T) {
	credential := "fake" + "-functions-credential"
	var r recorder
	r.start(0, 0, fault.Config{})
	r.request(proxy.Record{Seq: 1, Method: "GET", Path: "/", Header: http.Header{
		"x-FUNCTIONS-key": {credential}, "X-Ordinary": {"request"},
	}})
	r.shouldCaptureResponse(1)
	r.response(proxy.ResponseRecord{Seq: 1, Status: http.StatusOK, Header: http.Header{
		"X-Functions-Key": {credential}, "X-Ordinary": {"response"},
	}})
	for _, tc := range []struct {
		headers map[string]string
		want    string
	}{{r.entries[0].http.Headers, "request"}, {r.entries[0].cassette.Response.Headers, "response"}} {
		if len(tc.headers) != 1 || tc.headers["X-Ordinary"] != tc.want {
			t.Errorf("captured headers = %v", tc.headers)
		}
	}
}

func TestGD2411CaptureRedactsAzureCode(t *testing.T) {
	credential := "fake" + "-azure-credential"
	var r recorder
	r.start(0, 0, fault.Config{})
	r.request(proxy.Record{Seq: 1, Method: "GET", Path: "/run?code=" + credential + "#suffix&keep=yes", Header: http.Header{
		"Location": {"/next?code=" + credential + "#route?CODE=" + credential},
	}})
	r.shouldCaptureResponse(1)
	r.response(proxy.ResponseRecord{Seq: 1, Status: http.StatusFound, Header: http.Header{
		"Location": {"/next?%63ode=" + credential + "#code=" + credential},
	}})
	e := r.entries[0]
	if e.http.Path != "/run?code=REDACTED&keep=yes" {
		t.Errorf("captured path = %q", e.http.Path)
	}
	if got := e.http.Headers["Location"]; got != "/next?code=REDACTED#route?CODE=REDACTED" {
		t.Errorf("request location = %q", got)
	}
	if got := e.cassette.Response.Headers["Location"]; got != "/next?%63ode=REDACTED#code=REDACTED" {
		t.Errorf("response location = %q", got)
	}
}
