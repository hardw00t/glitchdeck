package proxy

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestGD2412UpstreamGRPCMessageScreenedBeforePublish(t *testing.T) {
	wireMessage := "rejected%20%22%67hp_" + strings.Repeat("x", 36) + "%22"
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/grpc")
		w.Header().Set("Grpc-Status", "7")
		w.Header().Set("Grpc-Message", wireMessage)
	}))
	upstream.Config.Protocols = H2CProtocols()
	upstream.Start()
	defer upstream.Close()
	target, err := ParseTarget(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}
	bus := telemetry.New()
	p := New(target, fault.Config{}, bus)
	addr := listenProxy(t, p)
	bus.SetEventDataFilter(nil)
	_, live, cancel := bus.Subscribe()
	defer cancel()

	transport := &http.Transport{Protocols: H2CProtocols()}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 3 * time.Second}
	frame := []byte{0, 0, 0, 0, 1, 'x'}
	response, err := client.Post("http://"+addr+"/service/Call", "application/grpc", bytes.NewReader(frame))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if _, err := io.Copy(io.Discard, response.Body); err != nil {
		t.Fatal(err)
	}
	if response.Header.Get("Grpc-Status") != "7" || response.Header.Get("Grpc-Message") != wireMessage {
		t.Fatal("upstream status and message were not delivered to the client")
	}
	select {
	case event := <-live:
		assertGD2412GRPCMessage(t, event, "")
	case <-time.After(3 * time.Second):
		t.Fatal("missing gRPC event")
	}
}

func TestGD2412GRPCHistoryScreensMessages(t *testing.T) {
	bus := telemetry.New()
	p := New(nil, fault.Config{}, bus)
	defer p.Close()
	registry := p.SigningSensitive()
	bus.SetEventDataFilter(nil)
	bus.PublishWithMetadata("grpc_call", map[string]any{"grpc_status": 7, "grpc_message": "quoted gh" + "p_" + strings.Repeat("x", 36)}, previewMetadataGRPC)
	p.installSigningRegistry(registry)
	assertGD2412GRPCMessage(t, bus.History(1)[0], "")

	secret := "opaque" + "-registry-fixture"
	message := "rejected: " + secret
	request := httptest.NewRequest(http.MethodPost, "/service/Call", nil)
	code := 7
	p.grpcEvent(0, 1, request, http.StatusOK, &code, "upstream", message, "", "", "", "", false, 0, 0, time.Now(), 0)
	assertGD2412GRPCMessage(t, bus.History(1)[0], message)
	t.Setenv("GD2412_GRPC_KEY", secret)
	(signing.Config{SecretEnv: "GD2412_GRPC_KEY"}).ObserveSecret(registry)
	assertGD2412GRPCMessage(t, bus.History(1)[0], "")
}

func assertGD2412GRPCMessage(t *testing.T, event telemetry.Event, want string) {
	t.Helper()
	var data struct {
		Code    int    `json:"grpc_status"`
		Message string `json:"grpc_message"`
	}
	if event.Type != "grpc_call" || json.Unmarshal(event.Data, &data) != nil || data.Code != 7 || data.Message != want {
		t.Fatal("unexpected gRPC status or message in telemetry")
	}
}
