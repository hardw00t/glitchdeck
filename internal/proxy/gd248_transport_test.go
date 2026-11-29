package proxy

import (
	"bytes"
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
	var output bytes.Buffer
	logger := log.New(idleDiagnosticFilter{output: &output}, "prefix ", log.LstdFlags|log.Lshortfile)
	logger.Printf("Unsolicited response received on idle HTTP channel starting with %q; err=%v", "ordinary sample", nil)
	logger.Print("ordinary log")
	if strings.Contains(output.String(), "ordinary sample") || !strings.Contains(output.String(), "ordinary log") {
		t.Fatal("idle diagnostic filter did not preserve ordinary logs safely")
	}
}
