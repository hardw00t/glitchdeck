package ui

import (
	"net/http"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
)

func TestGD2412CaptureOmitsDatadogKeys(t *testing.T) {
	credential := "fixture" + "-datadog-credential"
	headers := http.Header{"dd-APPLICATION-key": {credential}, "Dd-Api-Key": {credential}, "X-Ordinary": {"keep"}}
	var r recorder
	r.start(0, 0, fault.Config{})
	r.request(proxy.Record{Seq: 1, Method: "GET", Path: "/", Header: headers})
	r.shouldCaptureResponse(1)
	r.response(proxy.ResponseRecord{Seq: 1, Status: http.StatusOK, Header: headers})
	for _, captured := range []map[string]string{r.entries[0].http.Headers, r.entries[0].cassette.Response.Headers} {
		if len(captured) != 1 || captured["X-Ordinary"] != "keep" {
			t.Error("recording exposed a Datadog key or lost an ordinary header")
		}
	}
}
