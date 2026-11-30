package proxy

import (
	"testing"

	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestGD2412FormPreviewFollowup(t *testing.T) {
	bus := telemetry.New()
	p, endpoint := previewTestProxy(t, bus)
	_, live, cancel := bus.Subscribe()
	defer cancel()
	secret := "fixture-" + "opaque"
	const form = "application/x-www-form-urlencoded"
	const plain = "text/plain; charset=UTF-8"
	for _, tc := range []struct{ name, media, body, want string }{
		{"multipart", "multipart/form-data; boundary=x", "--x\r\nContent-Disposition: form-data; name=password\r\n\r\n" + secret + "\r\n--x--\r\n", ""},
		{"plain password", plain, "user=alice\r\nPASSWORD=" + secret + "\r\n", ""},
		{"plain ordinary", plain, "password=\r\nnot a password=example\r\n", "password=\r\nnot a password=example\r\n"},
		{"client assertion", form, "client_assertion=" + secret, ""},
		{"jwt bearer assertion", form, "assertion=" + secret, ""},
		{"subject token", form, "subject_token=" + secret, ""},
		{"actor token", form, "actor_token=" + secret, ""},
		{"literal semicolon", form, "note=value;client_secret=" + secret, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			publishTestUpload(t, p, endpoint, tc.media, tc.body)
			select {
			case event := <-live:
				if previewIn(t, event) != tc.want {
					t.Error("unexpected live form preview")
				}
			default:
				t.Fatal("missing upload event")
			}
			if events := bus.History(1); len(events) != 1 || previewIn(t, events[0]) != tc.want {
				t.Error("unexpected form preview in history")
			}
		})
	}
}
