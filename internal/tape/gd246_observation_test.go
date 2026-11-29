package tape

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Q14: opaque HTTP steps must register credentials before assertion diagnostics are formed.
func TestQ14OpaqueStepObservations(t *testing.T) {
	digest := func(kind string) string {
		sum := sha256.Sum256([]byte("q14 runtime " + kind))
		return hex.EncodeToString(sum[:])
	}
	if os.Getenv("GD246_OBSERVATION_CHILD") == "1" {
		for _, passthrough := range []bool{false, true} {
			for _, kind := range []string{"request", "informational", "response", "trailer"} {
				t.Run(kind+map[bool]string{false: "-blind", true: "-passthrough"}[passthrough], func(t *testing.T) {
					url := os.Getenv("GD246_OBSERVATION_TLS")
					step := &HTTP{URL: url + "/" + kind}
					if kind == "request" {
						step.Headers = map[string]string{"Stripe-Signature": "v1=" + digest(kind)}
					}
					doc := Tape{Version: 2, Target: os.Getenv("GD246_OBSERVATION_TARGET"), UpstreamAllow: []string{"127.0.0.1"}, Script: []Step{{HTTP: step}}, Assertions: []Assertion{{Name: "check", HTTPGet: "/" + kind, JSONEq: map[string]any{"value": "expected"}}}}
					if passthrough {
						doc.TLSMITM = true
						doc.TLSPassthrough = []string{strings.TrimPrefix(url, "https://")}
					}
					results, err := Run(t.Context(), doc, "")
					if err != nil || len(results) != 1 || len(results[0].Failures) != 1 || !strings.Contains(results[0].Failures[0], "REDACTED") {
						t.Fatal("opaque step material was not screened")
					}
				})
			}
		}
		return
	}
	tlsServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kind := strings.TrimPrefix(r.URL.Path, "/")
		sig := "v1=" + digest(kind)
		switch kind {
		case "informational":
			w.Header().Set("Stripe-Signature", sig)
			w.WriteHeader(http.StatusEarlyHints)
			w.Header().Del("Stripe-Signature")
		case "response":
			w.Header().Set("Stripe-Signature", sig)
		case "trailer":
			w.Header().Set("Trailer", "Stripe-Signature")
			defer w.Header().Set("Stripe-Signature", sig)
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer tlsServer.Close()
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"value": digest(strings.TrimPrefix(r.URL.Path, "/"))})
	}))
	defer target.Close()
	cert := filepath.Join(t.TempDir(), "root.pem")
	if err := os.WriteFile(cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsServer.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestQ14OpaqueStepObservations$")
	cmd.Env = append(os.Environ(), "GD246_OBSERVATION_CHILD=1", "GD246_OBSERVATION_TLS="+tlsServer.URL, "GD246_OBSERVATION_TARGET="+target.URL, "SSL_CERT_FILE="+cert)
	if err := cmd.Run(); err != nil {
		t.Fatal("opaque step observation subprocess failed")
	}
}
