package proxy

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
	"github.com/hardw00t/glitchdeck/internal/tlsmitm"
)

func TestGD2419FormCallbackPreview(t *testing.T) {
	for _, tc := range []struct {
		callback string
		omit     bool
	}{
		{"https://192.0.2.1/callback?access_token=opaque", true},
		{"https://192.0.2.1/callback#password=opaque", true},
		{"https://user:opaque@192.0.2.1/callback", true},
		{"/callback?access_token=opaque", true},
		{"https://192.0.2.1/callback?view=ordinary", false},
	} {
		body := "callback=" + url.QueryEscape(tc.callback)
		data, _ := json.Marshal(map[string]string{"body_snippet": body})
		clean := safeSigningEvent(new(signing.Sensitive), data, previewMetadataScannable|previewMetadataForm)
		var event map[string]any
		if err := json.Unmarshal(clean, &event); err != nil {
			t.Fatal(err)
		}
		_, present := event["body_snippet"]
		if present == tc.omit {
			t.Errorf("callback %q: preview present = %v", tc.callback, present)
		}
	}
}

func TestGD2419TLSFailureScreensProviderCredentialWithoutRegistry(t *testing.T) {
	ca, err := tlsmitm.Ephemeral()
	if err != nil {
		t.Fatal(err)
	}
	secret := "sk_" + "live_" + "fixturecredential"
	bus := telemetry.New()
	_, events, unsubscribe := bus.Subscribe()
	defer unsubscribe()
	p := New(nil, fault.Config{}, bus)
	p.SetOptions(Options{CA: ca})
	addr := listenProxy(t, p)
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = writer
	defer func() { os.Stderr = old; reader.Close(); writer.Close() }()
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	fmt.Fprint(c, "CONNECT 127.0.0.1:443 HTTP/1.1\r\nHost: 127.0.0.1:443\r\n\r\n")
	if _, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect}); err != nil {
		t.Fatal(err)
	}
	tc := tls.Client(c, &tls.Config{ServerName: secret, RootCAs: x509.NewCertPool(), MinVersion: tls.VersionTLS12})
	if err := tc.Handshake(); err == nil {
		t.Fatal("expected untrusted certificate")
	}
	select {
	case event := <-events:
		if event.Type != "tls_handshake_failed" || strings.Contains(string(event.Data), secret) || !strings.Contains(string(event.Data), "tls_handshake_failed") {
			t.Fatalf("unsafe TLS event: %s", event.Data)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("missing TLS failure event")
	}
	if p.TrafficStats().TLSRejected != 1 {
		t.Fatal("missing rejected count")
	}
	writer.Close()
	logged, err := io.ReadAll(reader)
	if err != nil || strings.Contains(string(logged), secret) || !strings.Contains(string(logged), "tls_handshake_failed") {
		t.Fatal("unsafe TLS stderr diagnostic")
	}
	for _, event := range bus.History(0) {
		if strings.Contains(string(event.Data), secret) {
			t.Fatal("unsafe TLS history")
		}
	}
}
