package ui

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/tape"
)

func TestSigningCaptureInheritsKnownDigest(t *testing.T) {
	digest := strings.Repeat("c6", 32)
	p, recording, _ := signingReviewRecorder(t, "preserve", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/echo" {
			fmt.Fprint(w, digest)
		}
	})
	recording.Stop()
	sendSigningReviewRequest(p, "/outside", "t=1,v1="+digest)
	recording.Start(p)
	sendSigningReviewRequest(p, "/echo", "")
	assertSigningExportBlocked(t, recording, digest)
}

func TestSigningConfigOnlyExportUsesCurrentRegistry(t *testing.T) {
	digest := strings.Repeat("a5", 32)
	p, recording, _ := signingReviewRecorder(t, "preserve", func(http.ResponseWriter, *http.Request) {})
	recording.Stop()
	p.Reset()
	recording.rec.reset()
	sendSigningReviewRequest(p, "/outside", "t=1,v1="+digest)
	p.SetConfig(fault.Config{Rules: []fault.Rule{{ID: "reset", Match: fault.Match{PathPrefix: "/" + digest}, Fault: fault.Fault{Type: "tcp-rst"}}}})
	assertSigningExportBlocked(t, recording, digest)
}

func TestSigningStopDetachesCaptureBeforeLaterOverflow(t *testing.T) {
	p, recording, _ := signingReviewRecorder(t, "preserve", func(http.ResponseWriter, *http.Request) {})
	sendSigningReviewRequest(p, "/clean", "")
	registry := p.SigningSensitive()
	p.Reset()
	recording.Stop()
	stopped, err := recording.Export("clean")
	if err != nil || len(stopped.Cassettes) != 1 {
		t.Fatal("expected a captured response")
	}
	header := http.Header{}
	for i := range 16385 {
		header.Set("Stripe-Signature", fmt.Sprintf("t=1,v1=%064x", i))
		registry.ObserveHeader(header)
	}
	if _, err := tape.PrepareExport(stopped, false); err != nil {
		t.Fatal("later registry overflow affected a stopped, clean recording")
	}
}
