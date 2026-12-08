package ui

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/tape"
)

func TestGD250RecorderScreensHeadersAndWebhook(t *testing.T) {
	var marker [16]byte
	if _, err := rand.Read(marker[:]); err != nil {
		t.Fatal(err)
	}
	secret := hex.EncodeToString(marker[:])
	var r recorder
	r.start(0, 0, fault.Config{})
	r.request(proxy.Record{Seq: 1, Method: "GET", Path: "/services/T123/B456/" + secret, At: time.Now(), Header: http.Header{"AeG-SaS-KeY": {secret}, "X-Ordinary-Key": {"visible"}}})
	r.response(proxy.ResponseRecord{Seq: 1, Status: 200, Intentional: true, Header: http.Header{"aeg-sas-key": {secret}, "X-Ordinary-Key": {"response-visible"}}})
	doc := r.tape(fault.Config{})
	var out bytes.Buffer
	if err := tape.Encode(&out, doc); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), secret) || !strings.Contains(out.String(), "visible") || !strings.Contains(out.String(), "response-visible") {
		t.Fatal("incorrect recording screening")
	}
}
