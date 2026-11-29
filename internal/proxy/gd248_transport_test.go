package proxy

import (
	"context"
	"log"
	"net/http"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
)

func TestGD248_T16_IdleDiagnosticFiltered(t *testing.T) {
	p := New(nil, fault.Config{}, nil)
	defer p.Close()
	p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"t=1,v" + "1=" + strings.Repeat("a4", 32)}})
	writer := log.Writer()
	transport := p.transportFor(context.Background(), false)
	if !transport.DisableKeepAlives || log.Writer() != writer {
		t.Fatal("protected transport did not isolate idle safety from global logging")
	}
}
