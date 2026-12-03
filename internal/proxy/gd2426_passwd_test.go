package proxy

import (
	"testing"

	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestGD2426PasswdFormPreview(t *testing.T) {
	bus := telemetry.New()
	p, endpoint := previewTestProxy(t, bus)
	_, live, cancel := bus.Subscribe()
	defer cancel()
	secret := "ordinary" + "-fixture"
	ordinary := "passport=travel&compass=north&bypass=false&passenger=fixture"
	for _, tc := range []struct{ body, want string }{
		{"user=fixture&%70asswd=" + secret, ""},
		{"db_passwd=" + secret, ""},
		{"profile%5Buser-PASSWORD.label%5D=" + secret, ""},
		{"profile%5Bpassword%5D_suffix=" + secret, ""},
		{ordinary, ordinary},
	} {
		publishTestUpload(t, p, endpoint, "application/x-www-form-urlencoded", tc.body)
		select {
		case event := <-live:
			if previewIn(t, event) != tc.want {
				t.Error("unexpected live form preview")
			}
		default:
			t.Fatal("missing request event")
		}
		if events := bus.History(1); len(events) != 1 || previewIn(t, events[0]) != tc.want {
			t.Error("unexpected cached form preview")
		}
	}
}
