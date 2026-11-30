package ui

import (
	"net/http"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
)

func TestGD2417RecordedCredentialHeadersAndPaths(t *testing.T) {
	var r recorder
	r.start(0, 0, fault.Config{})
	r.shouldCaptureResponse(1)
	headers := http.Header{
		"X-Parse-Master-Key":           {"synthetic" + "-master"},
		"X-Parse-Read-Only-Master-Key": {"synthetic" + "-read-only"},
	}
	urlHeaders := []string{"X-Original-URL", "X-Original-URI", "X-Rewrite-URL", "X-Forwarded-Uri"}
	callback := "/callback?code=" + "synthetic-code" + "&view=1"
	for _, name := range urlHeaders {
		headers[name] = []string{callback}
	}
	path := "/callback;%4ASESSIONID=" + "synthetic-session" + "?view=1"
	r.request(proxy.Record{Seq: 1, Method: "GET", Path: path, Header: headers})
	r.response(proxy.ResponseRecord{Seq: 1, Status: http.StatusOK})
	doc := r.tape(fault.Config{})
	if len(doc.Cassettes) != 1 || doc.Cassettes[0].Request.Path != "/callback;%4ASESSIONID=REDACTED" {
		t.Errorf("cassette path was not sanitized: %+v", doc.Cassettes)
	}
	step := doc.Script[0].HTTP
	if step.Path != "/callback;%4ASESSIONID=REDACTED?view=1" {
		t.Errorf("recorded request path = %q", step.Path)
	}
	for _, name := range urlHeaders {
		if got := step.Headers[name]; got != "/callback?code=REDACTED&view=1" {
			t.Errorf("recorded %s = %q", name, got)
		}
		if headers[name][0] != callback {
			t.Errorf("recorder changed input %s", name)
		}
	}
	for _, name := range []string{"X-Parse-Master-Key", "X-Parse-Read-Only-Master-Key"} {
		if _, ok := step.Headers[name]; ok {
			t.Errorf("recorded credential header %s", name)
		}
	}
}
