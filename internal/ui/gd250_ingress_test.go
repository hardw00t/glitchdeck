package ui

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/tape"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestGD250UnsafeLiveChangesAreNotPublished(t *testing.T) {
	const existing = `{"id":"delivery","enabled":true,"fault":{"type":"dup-webhook","params":{"signing":{"scheme":"stripe","secret_env":"GD250_SIGNING_KEY","mode":"preserve"}}}}`
	fresh := strings.Replace(existing, `"mode":"preserve"`, `"mode":"fresh"`, 1)
	var safeRule, freshRule fault.Rule
	if json.Unmarshal([]byte(existing), &safeRule) != nil || json.Unmarshal([]byte(fresh), &freshRule) != nil {
		t.Fatal("invalid rule fixture")
	}
	listener, err := net.Listen("tcp4", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	bus := telemetry.New()
	p := proxy.New(nil, fault.Config{Seed: 7, Rules: []fault.Rule{safeRule}}, bus)
	defer p.Close()
	if _, err := p.PrepareServe(listener); err != nil {
		t.Fatal(err)
	}
	p.SetSeq(4)
	recording := NewRecorder()
	recording.Start(p)
	defer recording.Stop()
	h := New(p, bus, Options{Recording: recording})
	var imported bytes.Buffer
	doc := tape.Tape{Version: 2, Target: "demo", Rules: []fault.Rule{safeRule}, ConfigChanges: []tape.ConfigChange{{BeforeSeq: 1, Rules: []fault.Rule{freshRule}}}}
	if err := tape.Encode(&imported, doc); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ method, path, body string }{
		{"PUT", "/api/faults", `{"seed":8,"rules":[` + fresh + `]}`},
		{"POST", "/api/faults", strings.Replace(fresh, "delivery", "new-delivery", 1)},
		{"PUT", "/api/faults/delivery", fresh},
		{"PATCH", "/api/faults/delivery", `{"params":{"signing":{"scheme":"stripe","secret_env":"GD250_SIGNING_KEY","mode":"fresh"}}}`},
		{"POST", "/api/tape/import", imported.String()},
	} {
		previous := p.Config()
		r := httptest.NewRequest(tc.method, "http://127.0.0.1"+tc.path, strings.NewReader(tc.body))
		r.RemoteAddr = "127.0.0.1:12345"
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "shared listener") {
			t.Fatalf("%s %s: %d %s", tc.method, tc.path, w.Code, w.Body.String())
		}
		exported, err := recording.Export("capture")
		if err != nil || len(exported.ConfigChanges) != 0 || p.Seq() != 4 || !reflect.DeepEqual(previous, p.Config()) || len(bus.History(0)) != 0 {
			t.Fatal("rejection changed configuration, sequence, timeline or events")
		}
	}
}
