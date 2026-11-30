package proxy

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestGD2412EncodedGRPCMessage(t *testing.T) {
	bus := telemetry.New()
	p := New(nil, fault.Config{}, bus)
	defer p.Close()
	bus.SetEventDataFilter(nil)
	_, live, cancel := bus.Subscribe()
	defer cancel()

	message := "rejected: " + base64.StdEncoding.EncodeToString([]byte("gh"+"p_"+strings.Repeat("x", 36)))
	code := 7
	request := httptest.NewRequest(http.MethodPost, "/service/Call", nil)
	p.grpcEvent(0, 1, request, http.StatusOK, &code, "upstream", message, "", "", "", "", false, 0, 0, time.Now(), 0)
	select {
	case event := <-live:
		assertGD2412GRPCMessage(t, event, "")
	default:
		t.Error("missing live gRPC event")
	}
}

func TestGD2412EncodedGRPCMessageHistory(t *testing.T) {
	bus := telemetry.New()
	p := New(nil, fault.Config{}, bus)
	defer p.Close()
	registry := p.SigningSensitive()
	bus.SetEventDataFilter(nil)
	message := "rejected: " + base64.StdEncoding.EncodeToString([]byte("gh"+"p_"+strings.Repeat("x", 36)))
	bus.PublishWithMetadata("grpc_call", map[string]any{"grpc_status": 7, "grpc_message": message}, previewMetadataGRPC)
	p.installSigningRegistry(registry)
	assertGD2412GRPCMessage(t, bus.History(1)[0], "")
}
