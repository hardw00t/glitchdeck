package proxy

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestGD2415SocketIOPreview(t *testing.T) {
	for _, filtered := range []bool{false, true} {
		bus := telemetry.New()
		p := New(nil, fault.Config{}, bus)
		t.Cleanup(p.Close)
		if !filtered {
			bus.SetEventDataFilter(nil)
		}
		for _, tc := range []struct{ payload, want string }{
			{`40{"token":"opaque"}`, ""},
			{`40/ns,{"token":"opaque"}`, ""},
			{`42/ns,7["auth",{"token":"opaque"}]`, ""},
			{`40/ns,{"token":"opaque","padding":"` + strings.Repeat("a", 80) + `"}`, ""},
			{`40/ns?private_token=opaque,`, ""},
			{`40/ns?private_token=REDACTED,`, ""},
			{`40/ns?%70rivate_token=opaque,{"message":"ordinary"}`, ""},
			{`40/ns?private_token=opaque&padding=` + strings.Repeat("a", 80) + `,`, ""},
			{`40/ns?keep=ordinary,`, `40/ns?keep=ordinary,`},
			{`40/ns?private_token=,`, `40/ns?private_token=,`},
			{`40/ns,{"message":"ordinary"}`, `40/ns,{"message":"ordinary"}`},
		} {
			pumpPreviewFrame(t, p, previewFrame(t, tc.payload))
			var row struct{ Preview string }
			if err := json.Unmarshal(bus.History(1)[0].Data, &row); err != nil || row.Preview != tc.want {
				t.Errorf("filtered=%v: unexpected preview %q (%v)", filtered, row.Preview, err)
			}
		}
	}
}

func TestGD2415GRPCMessageTelemetry(t *testing.T) {
	bus := telemetry.New()
	p := New(nil, fault.Config{}, bus)
	t.Cleanup(p.Close)
	bus.SetEventDataFilter(nil)
	r := httptest.NewRequest("POST", "http://127.0.0.1/service/method", nil)
	code := 13
	for _, tc := range []struct{ message, want string }{
		{`{"password":"opaque"}`, ""},
		{`{"message":"ordinary"}`, `{"message":"ordinary"}`},
	} {
		p.grpcEvent(0, 1, r, 200, &code, "upstream", tc.message, "", "", "", "", false, 1, 0, time.Now(), 0)
		var row struct {
			Message string `json:"grpc_message"`
			Status  int    `json:"grpc_status"`
		}
		if err := json.Unmarshal(bus.History(1)[0].Data, &row); err != nil || row.Message != tc.want || row.Status != code {
			t.Errorf("unexpected gRPC telemetry %+v (%v)", row, err)
		}
	}
}

func TestGD2415PrivateTokenWirePath(t *testing.T) {
	bus := telemetry.New()
	p := New(nil, fault.Config{}, bus)
	t.Cleanup(p.Close)
	p.publishWithMetadata(0, "http_req", map[string]string{"path": "/api?private_token=opaque&keep=1"}, 0)
	var row struct{ Path string }
	if err := json.Unmarshal(bus.History(1)[0].Data, &row); err != nil || row.Path != "/api?private_token=REDACTED&keep=1" {
		t.Fatalf("unexpected wire path %q (%v)", row.Path, err)
	}
}
