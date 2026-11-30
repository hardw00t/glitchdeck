package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestGD2417GRPCEventUsesSanitizedPath(t *testing.T) {
	bus := telemetry.New()
	p := New(nil, fault.Config{}, bus)
	defer p.Close()
	secret := "fixture" + "-session"
	for _, param := range []string{"jsessionid", "%6Asessionid"} {
		path := "/fixture.Service;" + param + "=" + secret + "/Call;jsessionid=" + secret + "?view=1"
		request := httptest.NewRequest(http.MethodPost, path, nil)
		p.grpcEvent(0, 1, request, http.StatusOK, nil, "proxy", "", "", "", "", "", false, 0, 0, time.Now(), 0)
		var event struct{ Service, Method string }
		if err := json.Unmarshal(bus.History(1)[0].Data, &event); err != nil {
			t.Fatal(err)
		}
		if event.Service != "fixture.Service;jsessionid=REDACTED" || event.Method != "Call;jsessionid=REDACTED" {
			t.Errorf("published labels not sanitized: %+v", event)
		}
		if got := request.URL.RequestURI(); got != path {
			t.Errorf("request URI changed: %q", got)
		}
	}
}
