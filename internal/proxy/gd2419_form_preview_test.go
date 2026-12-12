package proxy

import (
	"net/url"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestGD2419RequestFormPreviewPublication(t *testing.T) {
	bus := telemetry.New()
	p, endpoint := previewTestProxy(t, bus)
	marker := "form-" + "fixture"
	for _, tc := range []struct {
		name, media, body string
		omit              bool
	}{
		{"relative form callback", "application/x-www-form-urlencoded", "next=" + url.QueryEscape("callback?code="+marker), true},
		{"plain form callback", "text/plain", "label=ordinary\r\nnext=?code=" + marker + "\r\n", true},
		{"ordinary plain form", "text/plain", "note=ok.", false},
		{"multipart still omitted", "multipart/form-data; boundary=b", "--b\r\nContent-Disposition: form-data; name=note\r\n\r\nordinary\r\n--b--\r\n", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			publishTestUpload(t, p, endpoint, tc.media, tc.body)
			want := tc.body
			if tc.omit {
				want = ""
			}
			events := bus.History(1)
			if len(events) != 1 {
				t.Fatal("missing HTTP request event")
			}
			if got := previewIn(t, events[0]); got != want {
				t.Errorf("unexpected request preview: %q", got)
			}
		})
	}
}
