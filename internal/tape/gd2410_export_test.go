package tape

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
)

func TestGD2410ExportEmbeddedUTF16(t *testing.T) {
	for _, order := range []utf16Order{binary.LittleEndian, binary.BigEndian} {
		for _, sample := range []struct{ value, kind string }{
			{`{"value":"\u0067h` + "p_" + strings.Repeat("X", 36) + `"}`, "github"},
			{`{"value":"ordinary"}`, ""},
		} {
			data := order.AppendUint16(nil, 0xfeff)
			for _, r := range sample.value {
				data = order.AppendUint16(data, uint16(r))
			}
			body := `{"attachment":"` + base64.StdEncoding.EncodeToString(data) + `"}`
			doc := Tape{Cassettes: []Cassette{{Request: CassetteRequest{Method: "GET", Path: "/"}, Response: CassetteResponse{Status: 200, Headers: map[string]string{"Content-Type": "application/json"}, Body: body}}}}
			for _, redact := range []bool{false, true} {
				_, err := PrepareExport(doc, redact)
				var blocked *ExportBlockedError
				if sample.kind == "" && err != nil || sample.kind != "" && (!errors.As(err, &blocked) || blocked.Kind != sample.kind) {
					t.Errorf("incorrect export result for %s (redact=%v): %v", order, redact, err)
				}
			}
		}
	}
}

func TestGD2410ResetPreservesEncodedJSONExportGuard(t *testing.T) {
	digest := strings.Repeat("ab", 32)
	encoded := base64.StdEncoding.EncodeToString([]byte(`{"digest":"\u0061` + digest[1:] + `"}`))
	cfg := fault.Config{Rules: []fault.Rule{{ID: "fixture", Match: fault.Match{PathPrefix: "/" + encoded}, Fault: fault.Fault{Type: "delay"}}}}
	p := proxy.New(nil, cfg, nil)
	t.Cleanup(p.Close)
	p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v" + "1=" + digest}})
	assertBlocked := func(stage string) {
		t.Helper()
		var blocked *ExportBlockedError
		if _, err := PrepareExport(Tape{Rules: p.Config().Rules, signingSensitive: p.SigningSensitive()}, false); !errors.As(err, &blocked) || blocked.Kind != "signing_material" {
			t.Errorf("%s reset: retained configuration was not blocked: %v", stage, err)
		}
	}
	assertBlocked("before")
	p.Reset()
	assertBlocked("after")
}
