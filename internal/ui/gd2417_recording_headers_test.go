package ui

import (
	"net/http"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
)

func TestGD2417RecordingURLHeaders(t *testing.T) {
	credential := "sk_" + "test_synthetic"
	headers := http.Header{
		"Location":              {"/next?token=" + credential + "&keep=yes"},
		"Content-Location":      {"/next?token=" + credential + "&keep=yes"},
		"X-Original-Url":        {"/next?token=" + credential + "&keep=yes"},
		"X-Original-Uri":        {"/next?token=" + credential + "&keep=yes"},
		"X-Rewrite-Url":         {"/next?token=" + credential + "&keep=yes"},
		"X-Forwarded-Uri":       {"/next?token=" + credential + "&keep=yes"},
		"X-Envoy-Original-Path": {"/next?token=" + credential + "&keep=yes"},
		"X-Ordinary":            {"unchanged"},
		"Link":                  {"ordinary-link"},
		"Refresh":               {"ordinary-refresh"},
	}
	var r recorder
	r.start(0, 0, fault.Config{})
	r.request(proxy.Record{Seq: 1, Method: "GET", Path: "/", Header: headers})
	r.shouldCaptureResponse(1)
	r.response(proxy.ResponseRecord{Seq: 1, Status: http.StatusOK, Header: headers})
	for side, got := range map[string]map[string]string{"request": r.entries[0].http.Headers, "response": r.entries[0].cassette.Response.Headers} {
		for _, name := range []string{"Location", "Content-Location", "X-Original-Url", "X-Original-Uri", "X-Rewrite-Url", "X-Forwarded-Uri", "X-Envoy-Original-Path"} {
			if got[name] != "/next?token=REDACTED&keep=yes" {
				t.Errorf("%s %s = %q", side, name, got[name])
			}
		}
		if got["X-Ordinary"] != "unchanged" {
			t.Errorf("%s ordinary header = %q", side, got["X-Ordinary"])
		}
	}
	if r.entries[0].http.Headers["Link"] != "ordinary-link" || r.entries[0].http.Headers["Refresh"] != "ordinary-refresh" {
		t.Error("request Link or Refresh changed")
	}
	if _, ok := r.entries[0].cassette.Response.Headers["Link"]; ok {
		t.Error("response Link retained")
	}
	if _, ok := r.entries[0].cassette.Response.Headers["Refresh"]; ok {
		t.Error("response Refresh retained")
	}
}
