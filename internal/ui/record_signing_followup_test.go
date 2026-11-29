package ui

import (
	"fmt"
	"net/http"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/tape"
)

func TestSigningNewRecordingInheritsDigestOverflowUntilReset(t *testing.T) {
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
	if _, err := tape.PrepareExport(fresh, false); err == nil {
		t.Fatal("new recording did not inherit session overflow")
	}
	if _, err := tape.PrepareExport(old, true); err == nil {
		t.Fatal("old snapshot lost its own export guard")
	}
	p.Reset()
	recording.Start(p)
	sendSigningReviewRequest(p, "/reset", "")
	recording.Stop()
	afterReset, err := recording.Export("reset")
	if err != nil || len(afterReset.Cassettes) != 1 {
		t.Fatal("expected a captured response after reset")
	}
	if _, err := tape.PrepareExport(afterReset, false); err != nil {
		t.Fatal("proxy reset did not clear session overflow")
	}
}
