package ui

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/tape"
)

func TestSigningNewRecordingIsolatesDigestOverflow(t *testing.T) {
	p, recording, _ := signingReviewRecorder(t, "preserve", func(w http.ResponseWriter, r *http.Request) {})
	h := http.Header{}
	for i := range 16385 {
		h.Set("Stripe-Signature", fmt.Sprintf("t=1,v1=%064x", i))
		p.SigningSensitive().ObserveHeader(h)
	}
	sendSigningReviewRequest(p, "/old", "")
	recording.Stop()
	old, err := recording.Export("old")
	if err != nil || len(old.Cassettes) != 1 {
		t.Fatal("expected a captured response in the old recording")
	}
	if _, err := tape.PrepareExport(old, false); err == nil {
		t.Fatal("overflow must fail closed in the affected recording")
	}
	recording.Start(p)
	h.Set("Stripe-Signature", fmt.Sprintf("t=1,v1=%064x", 16385))
	p.SigningSensitive().ObserveHeader(h)
	sendSigningReviewRequest(p, "/new", "")
	recording.Stop()
	fresh, err := recording.Export("new")
	if err != nil || len(fresh.Cassettes) != 1 {
		t.Fatal("expected a captured response in the new recording")
	}
	if _, err := tape.PrepareExport(fresh, false); err != nil {
		t.Fatal("new recording inherited unrelated digest overflow")
	}
	if _, err := tape.PrepareExport(old, true); err == nil {
		t.Fatal("old snapshot lost its own export guard")
	}
}
