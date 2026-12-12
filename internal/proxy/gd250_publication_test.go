package proxy

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestGD250UpgradeStripsOnlyOnReversePath(t *testing.T) {
	for _, forward := range []bool{false, true} {
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Upgrade") != "websocket" || r.Header.Get(gd250IngressHeader) != "" {
				t.Error("wrong upstream upgrade headers")
			}
			for _, name := range []string{"Forwarded", "X-Forwarded-For"} {
				want := 0
				if forward {
					want = 2
				}
				if len(r.Header.Values(name)) != want {
					t.Errorf("forward=%t: wrong forwarding header count for %s", forward, name)
				}
			}
			w.WriteHeader(http.StatusUpgradeRequired)
		}))
		target, err := ParseTarget(up.URL)
		if err != nil {
			t.Fatal(err)
		}
		p := New(target, fault.Config{}, nil)
		p.SetOptions(Options{AllowLoopbackEgress: true})
		path := "/socket"
		if forward {
			path = up.URL + path
		}
		r := httptest.NewRequest(http.MethodGet, path, nil)
		if !forward {
			r.Host = "localhost"
		}
		r.Header = http.Header{
			"Connection": {"Upgrade"}, "Upgrade": {"websocket"}, "Sec-Websocket-Version": {"13"},
			"Sec-Websocket-Key": {base64.StdEncoding.EncodeToString([]byte("fixture-web-key!"))},
			"Forwarded":         {"for=first", "for=second"}, "X-Forwarded-For": {"first", "second"}, gd250IngressHeader: {gd250Opaque(t)},
		}
		w := httptest.NewRecorder()
		p.ServeHTTP(w, r)
		if w.Code != http.StatusUpgradeRequired {
			t.Errorf("forward=%t: unexpected upgrade status %d", forward, w.Code)
		}
		p.Close()
		up.Close()
	}
}

func TestGD250PreviewScreensHARAndAssignments(t *testing.T) {
	marker := gd250Opaque(t)
	for _, tc := range []struct {
		body, media string
		hidden      bool
	}{
		{`{"log":{"headers":[{"value":"` + marker + `","name":"aeg-sas-key"}]}}`, "application/json", true},
		{`{"log":{"headers":[{"name":"aeg-sas-key","value":"` + marker + `"}]}}`, "application/json", true},
		{"\ufeffPGPASSWORD=" + marker + "\r\n", "text/plain", true},
		{`{"headers":[{"name":"aeg-sas-key"},{"value":"ordinary"}]}`, "application/json", false},
		{"PGPASSWORD=\r\nordinary=value\r\n", "text/plain", false},
	} {
		bus := telemetry.New()
		p := New(nil, fault.Config{}, bus)
		p.SetOptions(Options{CassetteUpstream: func(r *http.Request) (*http.Response, error) {
			_, _ = io.Copy(io.Discard, r.Body)
			return &http.Response{StatusCode: 204, Body: http.NoBody}, nil
		}})
		r := webhookRequest("/", tc.body)
		r.Header.Set("Content-Type", tc.media)
		p.ServeHTTP(httptest.NewRecorder(), r)
		events := bus.History(0)
		p.Close()
		if len(events) != 1 || bytes.Contains(events[0].Data, []byte(marker)) {
			t.Fatal("missing or unsafe HTTP event")
		}
		var got struct {
			Snippet string `json:"body_snippet"`
		}
		if err := json.Unmarshal(events[0].Data, &got); err != nil || (got.Snippet == "") != tc.hidden || !tc.hidden && got.Snippet != tc.body {
			t.Errorf("media=%s hidden=%t: unexpected preview", tc.media, tc.hidden)
		}
	}
}
