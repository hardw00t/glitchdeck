package proxy

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

func TestGD2418StreamBearerHeaderPublication(t *testing.T) {
	secret := "opaque" + "-fixture"
	header := "Authorization: Bearer " + secret
	for _, value := range []struct{ name, text string }{
		{"raw", header},
		{"percent", url.PathEscape(header)},
		{"base64", base64.StdEncoding.EncodeToString([]byte(header))},
		{"entity", "Authorization&#58; Bearer " + secret},
	} {
		for _, stream := range []struct {
			name, field string
			metadata    uint32
		}{
			{"websocket", "preview", previewMetadataWS | previewMetadataWSComplete},
			{"sse", "preview", previewMetadataSSE},
			{"grpc", "grpc_message", previewMetadataGRPC},
		} {
			t.Run(value.name+"/"+stream.name, func(t *testing.T) {
				data, err := json.Marshal(map[string]string{stream.field: value.text})
				if err != nil {
					t.Fatal(err)
				}
				var event map[string]any
				if err := json.Unmarshal(safeSigningEvent(new(signing.Sensitive), data, stream.metadata), &event); err != nil {
					t.Fatal(err)
				}
				if _, retained := event[stream.field]; retained {
					t.Fatal("credential-bearing preview was published")
				}
			})
		}
	}
}

func TestGD2418StreamOrdinaryBearerTextRemainsVisible(t *testing.T) {
	for _, text := range []string{"ordinary message", "Bearer opaque-fixture", "X-Authorization: Bearer opaque-fixture"} {
		if !safeWebSocketPreview(nil, text) || !safeStreamPreviewWithJSON(nil, text, true) || unsafeGRPCMessage(nil, text) {
			t.Errorf("ordinary stream text rejected: %q", text)
		}
	}
}
