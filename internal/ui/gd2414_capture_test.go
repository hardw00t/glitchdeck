package ui

import (
	"net/http"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
)

func TestGD2414CaptureOmitsFastlyAndJFrogKeys(t *testing.T) {
	secret := "fixture-" + "vendor-key"
	headers := http.Header{"FASTLY-key": {secret}, "X-JFROG-Art-API": {secret}, "X-Ordinary": {"keep"}}
	var r recorder
	r.start(0, 0, fault.Config{})
	r.request(proxy.Record{Seq: 1, Method: "GET", Path: "/", Header: headers})
	captured := r.entries[0].http.Headers
	if len(captured) != 1 || captured["X-Ordinary"] != "keep" {
		t.Error("capture leaked vendor credentials or lost an ordinary header")
	}
	//lint:ignore SA1008 the non-canonical header keys are deliberate
	if len(headers) != 3 || headers["FASTLY-key"][0] != secret || headers["X-JFROG-Art-API"][0] != secret {
		t.Error("capture changed the original headers")
	}
}

func TestGD2414CaptureKeepsOrdinaryAndOmitsTransportHeaders(t *testing.T) {
	secret := "fixture-" + "registry-value"
	headers := http.Header{
		"X-Registry-Config": {secret},
		"Referer":           {"https://example.test/path"},
		"Connection":        {"keep-alive"},
		"X-Ordinary":        {"keep"},
	}
	var r recorder
	r.start(0, 0, fault.Config{})
	r.request(proxy.Record{Seq: 1, Method: "GET", Path: "/", Header: headers})
	captured := r.entries[0].http.Headers
	if len(captured) != 1 || captured["X-Ordinary"] != "keep" {
		t.Errorf("unexpected captured headers: %v", captured)
	}
}
