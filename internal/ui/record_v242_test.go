package ui

import (
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"testing"
	"time"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/tape"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestSigningClippedBodiesOmittedAtExport(t *testing.T) {
	for _, mode := range []string{"configured", "late registry", "unsigned"} {
		t.Run(mode, func(t *testing.T) {
			var cfg fault.Config
			if mode == "configured" {
				cfg.Rules = []fault.Rule{{ID: "signed", Enabled: true, Match: fault.Match{PathPrefix: "/"}, Fault: fault.Fault{Type: "dup-webhook", Params: map[string]any{"signing": map[string]any{"scheme": "stripe", "secret_env": "TEST_SIGNING_SECRET", "mode": "fresh"}}}}}
			}
			p := proxy.New(nil, cfg, telemetry.New())
			defer p.Close()
			recording := NewRecorder()
			recording.Start(p)
			r := &recording.rec
			var random [32]byte
			if _, err := rand.Read(random[:]); err != nil {
				t.Fatal("random fixture unavailable")
			}
			body := hex.EncodeToString(random[:])
			for seq := uint64(1); seq <= 2; seq++ {
				requestBody := body
				if seq == 2 {
					requestBody = "complete request"
				}
				r.shouldCaptureResponse(seq)
				var requestHeaders, responseHeaders http.Header
				if mode == "configured" {
					if seq == 1 {
						requestHeaders = http.Header{"Content-Encoding": {"gzip"}}
					} else {
						responseHeaders = http.Header{"Content-Type": {"application/json"}}
					}
				}
				r.request(proxy.Record{Seq: seq, At: time.Now(), Method: "POST", Path: "/same", Header: requestHeaders, Body: []byte(requestBody), BodyTruncated: seq == 1 && mode != "late registry", UnrecordableBody: seq == 1 && mode == "late registry", SSE: seq == 1})
				r.response(proxy.ResponseRecord{Seq: seq, Status: 200, Header: responseHeaders, Body: []byte(body), Truncated: true, TrailersOnly: seq == 1})
			}
			before, _ := recording.Export("before")
			if mode == "late registry" {
				digest := body[32:] + body[:32]
				p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"t=1,v1=" + digest}})
				if _, err := tape.PrepareExport(before, false); err == nil {
					t.Fatal("unsigned clipped snapshot was exportable after signing material was registered")
				}
			}
			doc, err := recording.Export("capture")
			if err != nil || !doc.Incomplete || !doc.Truncated || len(doc.Script) != 2 || len(doc.Cassettes) != 2 {
				t.Fatal("missing incomplete capture metadata")
			}
			if doc.Script[0].Stream == nil || doc.Script[1].HTTP == nil {
				t.Fatal("missing expected steps")
			}
			if mode == "unsigned" {
				if doc.Script[0].Stream.Body != body || doc.Cassettes[1].Response.Body != body || doc.Cassettes[0].Request.BodySHA256 == "" {
					t.Fatal("unsigned capture changed")
				}
				return
			}
			if doc.Script[0].Stream.Body == "" || doc.Script[0].Stream.Body == body || doc.Cassettes[0].Request.BodySHA256 != "" {
				t.Fatal("clipped request was not safely omitted")
			}
			if doc.Cassettes[1].Response.Body == "" || doc.Cassettes[1].Response.Body == body || !doc.Cassettes[1].Response.Truncated || doc.Cassettes[1].Response.BodyEncoding != "" {
				t.Fatal("clipped response was not safely omitted")
			}
			if doc.Script[1].HTTP.Body != "complete request" || doc.Cassettes[0].Response.Body != body {
				t.Fatal("complete bodies changed")
			}
			if mode == "late registry" && (before.Script[0].Stream.Body != body || before.Cassettes[1].Response.Body != body) {
				t.Fatal("export changed retained earlier snapshot")
			}
			if mode == "configured" {
				if _, err := tape.PrepareExport(doc, false); err != nil {
					t.Fatal("clipped body marker was not exportable")
				}
			}
		})
	}
}
