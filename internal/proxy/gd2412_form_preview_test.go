package proxy

import (
	"testing"

	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestGD2412FormPreviewOmitsNamedCredentials(t *testing.T) {
	bus := telemetry.New()
	p, endpoint := previewTestProxy(t, bus)
	_, live, cancel := bus.Subscribe()
	defer cancel()
	secret := "fixture" + "-value"
	for _, tc := range []struct{ body, want string }{
		{"grant_type=client_credentials&%43lient_Secret=" + secret, ""},
		{"scope=read+only&client_secret=", "scope=read+only&client_secret="},
	} {
		publishTestUpload(t, p, endpoint, "application/x-www-form-urlencoded; charset=UTF-8", tc.body)
		select {
		case event := <-live:
			if previewIn(t, event) != tc.want {
				t.Error("unexpected live form preview")
			}
		default:
			t.Fatal("missing request event")
		}
		if events := bus.History(1); len(events) != 1 || previewIn(t, events[0]) != tc.want {
			t.Error("unexpected form preview in history")
		}
	}
}

func TestGD2412BufferedFormPreviewRejectsCredentials(t *testing.T) {
	registry := new(signing.Sensitive)
	if safeFormPreview(registry, "client_secret=fixture"+"-value") {
		t.Error("buffered form preview accepted a named credential")
	}
	if !safeFormPreview(registry, "scope=read+only&client_secret=") {
		t.Error("buffered form preview rejected an ordinary form")
	}
}
