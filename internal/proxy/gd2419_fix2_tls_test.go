package proxy

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
	"github.com/hardw00t/glitchdeck/internal/tlsmitm"
)

func TestGD2419Fix2TLSFailureScreensEncodedDNSLabel(t *testing.T) {
	key := "opaque" + "-fixturecredential"
	t.Setenv("GD2419_FIX2_TLS_TEST_SECRET", key)
	label := base64.RawURLEncoding.EncodeToString([]byte(key)) + ".192.0.2.2"
	for _, tc := range []struct{ name, host, sni string }{
		{"CONNECT authority", label, "127.0.0.1"},
		{"TLS server name", "127.0.0.1", label},
		{"ordinary handshake", "127.0.0.1", "127.0.0.1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ca, err := tlsmitm.Ephemeral()
			if err != nil {
				t.Fatal(err)
			}
			bus := telemetry.New()
			_, events, unsubscribe := bus.Subscribe()
			defer unsubscribe()
			p := New(nil, fault.Config{}, bus)
			p.SetOptions(Options{CA: ca, UpstreamAllow: []string{label}})
			(signing.Config{Scheme: "stripe", SecretEnv: "GD2419_FIX2_TLS_TEST_SECRET"}).ObserveSecret(p.SigningSensitive())
			addr := listenProxy(t, p)
			readStderr := captureGD2419Fix2TLSStderr(t)
			c, err := net.DialTimeout("tcp", addr, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(3 * time.Second))
			authority := net.JoinHostPort(tc.host, "443")
			if _, err := fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", authority, authority); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodConnect})
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("CONNECT status = %d", resp.StatusCode)
			}
			client := tls.Client(c, &tls.Config{ServerName: tc.sni, RootCAs: x509.NewCertPool(), MinVersion: tls.VersionTLS12})
			if err := client.Handshake(); err == nil {
				t.Fatal("expected untrusted certificate failure")
			}
			select {
			case event := <-events:
				if event.Type != "tls_handshake_failed" || strings.Contains(string(event.Data), label) {
					t.Error("live TLS diagnostic did not screen encoded credential")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("missing TLS failure event")
			}
			for _, event := range bus.History(0) {
				if strings.Contains(string(event.Data), label) {
					t.Error("TLS history retained encoded credential")
				}
			}
			if logged := readStderr(); strings.Contains(logged, label) || !strings.Contains(logged, "tls_handshake_failed:") {
				t.Error("stderr TLS diagnostic missing or contained encoded material")
			}
		})
	}
}

func TestGD2419Fix2TLSStderrDiscardsStaleScreen(t *testing.T) {
	const env = "GD2419_FIX2_TLS_TEST_SECRET"
	key := "opaque" + "-fixturecredential"
	t.Setenv(env, key)
	for _, replace := range []bool{false, true} {
		p := New(nil, fault.Config{}, nil)
		t.Cleanup(p.Close)
		registry := p.SigningSensitive()
		_, revision := registry.State()
		if replace {
			p.resetSigningRegistry()
		}
		(signing.Config{SecretEnv: env}).ObserveSecret(p.SigningSensitive())
		t.Run(fmt.Sprintf("replace=%t", replace), func(t *testing.T) {
			readStderr := captureGD2419Fix2TLSStderr(t)
			p.logTLSHandshakeFailure(registry, revision, "127.0.0.1:443", key, "remote error")
			if logged := readStderr(); logged != "tls_handshake_failed: TLS handshake failed\n" {
				t.Error("stale screen did not fall back to a fixed failure message")
			}
		})
	}
}

func captureGD2419Fix2TLSStderr(t *testing.T) func() string {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = writer
	t.Cleanup(func() {
		os.Stderr = old
		reader.Close()
		writer.Close()
	})
	return func() string {
		t.Helper()
		if err := writer.Close(); err != nil {
			t.Fatal(err)
		}
		logged, err := io.ReadAll(reader)
		if err != nil {
			t.Fatal(err)
		}
		return string(logged)
	}
}
