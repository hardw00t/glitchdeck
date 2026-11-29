package tape

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/tlsmitm"
)

// N2: JSON base64 can include registered bytes at any position within a quantum.
func TestGD245N2Base64SigningMaterial(t *testing.T) {
	key := string([]byte{0xfb, 0xff, 0xbf, 0xef, 0xfe, 0xfe, 0xef})
	t.Setenv("GD245_EXPORT_KEY", key)
	var registry signing.Sensitive
	(signing.Config{SecretEnv: "GD245_EXPORT_KEY"}).ObserveSecret(&registry)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		for offset := range 3 {
			blob := strings.Repeat("x", offset) + key + strings.Repeat("y", offset)
			encoded := enc.EncodeToString([]byte(blob))
			if offset == 0 {
				encoded = encoded[:4] + "\r\n" + encoded[4:]
			}
			if offset > 0 {
				encoded = strings.Repeat("z", offset) + "_" + encoded
			}
			body, err := json.Marshal(map[string]string{"payload": encoded})
			if err != nil {
				t.Fatal(err)
			}
			doc := Tape{Script: []Step{{HTTP: &HTTP{Body: string(body), Headers: map[string]string{"Content-Type": "application/json"}}}}}
			if _, err := PrepareExport(doc, false); err != nil {
				t.Fatal("unsigned base64 export blocked")
			}
			for _, redact := range []bool{false, true} {
				var blocked *ExportBlockedError
				if _, err := PrepareExport(doc.WithSigningProtection(&registry), redact); !errors.As(err, &blocked) || blocked.Kind != "signing_material" {
					t.Errorf("base64 export not blocked: offset %d, redact %t", offset, redact)
				}
			}
		}
	}
}

// N3: validation errors must not repeat a rejected passthrough entry.
func TestGD245N3TapePassthroughDiagnostic(t *testing.T) {
	value := "synthetic-" + "credential"
	err := validate(Tape{Version: 2, Target: "demo", TLSPassthrough: []string{"127.0.0.1", "127.0.0.1/?token=" + value}})
	if err == nil || !strings.Contains(err.Error(), "tls_passthrough[1]: host must not contain") || strings.Contains(err.Error(), value) {
		t.Fatal("validation did not report only the entry index and reason")
	}
}

// N4: the final registry includes signatures observed after a fault applied.
func TestGD245N4RunFaultMetadata(t *testing.T) {
	id := strings.Repeat("b7", 32)
	t.Setenv(id, "")
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/observe" {
			w.Header().Set("Stripe-Signature", "t=1,v1="+id)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	minApplied := uint64(1)
	doc := Tape{Version: 2, Target: upstream.URL, UpstreamAllow: []string{"127.0.0.1"},
		Rules: []fault.Rule{
			{ID: id, Enabled: true, Match: fault.Match{PathPrefix: "/apply"}, Fault: fault.Fault{Type: "latency-wave", Params: map[string]any{"base_ms": 1}}},
			{ID: "retry", Enabled: true, Match: fault.Match{PathPrefix: "/retry"}, Fault: fault.Fault{Type: "dup-webhook", Params: map[string]any{
				"delay_ms": 0, "signing": map[string]any{"scheme": "stripe", "secret_env": id},
			}}},
		},
		Script: []Step{{HTTP: &HTTP{Path: "/apply"}}, {HTTP: &HTTP{Path: "/observe"}}, {HTTP: &HTTP{Method: "POST", Path: "/retry", Body: "payload"}}},
		Expect: Expect{Faults: []FaultExpect{{Rule: id, MinApplied: &minApplied}}},
	}
	results, report, err := RunWithReport(t.Context(), doc, "")
	if err != nil || len(results) != 1 || len(results[0].Failures) != 0 || len(report.AppliedFaults) != 2 {
		t.Fatal("fault was not recorded and checked")
	}
	got := report.AppliedFaults[0]
	if got.RuleID == id || results[0].Name != "fault REDACTED" || got.Type != "latency-wave" || got.Count != 1 {
		t.Fatal("public metadata leaked an ID or lost the fault type/count")
	}
	retry := report.AppliedFaults[1]
	if retry.Replays == nil || retry.Count != 0 || retry.Replays.Outcomes[signing.MissingSecret] != 1 ||
		retry.Replays.MissingSigningEnv[id] != 0 || retry.Replays.MissingSigningEnv["REDACTED"] != 1 {
		t.Fatal("missing-key metadata leaked the environment name or lost its count")
	}
	if _, leaked := report.Rules[id]; leaked || report.Rules["REDACTED"].Applied != 1 ||
		report.Rules["retry"].Replays.MissingSigningEnv[id] != 0 {
		t.Fatal("rule statistics leaked registered metadata or lost a count")
	}
}

// N6: a leading declaration is allowed; processing instructions elsewhere are not.
func TestGD245N6XMLProcessingInstructions(t *testing.T) {
	for _, tc := range []struct {
		body    string
		blocked bool
	}{
		{`<?xml version="1.0"?><root>value</root>`, false},
		{`A note about <?instruction sample?> in plain text`, false},
		{`<?xml version="1.0"?><root>syn<?instruction sample?>thetic</root>`, true},
		{`<?instruction sample?><root/>`, true},
		{`<?instruction sample?><!DOCTYPE root><root/>`, true},
	} {
		doc := Tape{Script: []Step{{HTTP: &HTTP{Signing: &signing.Config{Mode: "preserve"}, Body: tc.body}}}}
		_, err := PrepareExport(doc, false)
		var blocked *ExportBlockedError
		if tc.blocked && (!errors.As(err, &blocked) || blocked.Kind != "unscannable_xml_entity") || !tc.blocked && err != nil {
			t.Errorf("unexpected XML screening for %q", tc.body)
		}
	}
}

// N7: protected markup must not export browser-executable content.
func TestGD245N7ScriptBearingMarkup(t *testing.T) {
	for _, tc := range []struct {
		media, body string
		blocked     bool
	}{
		{"text/html", `<DIV><ScRiPt>value = '\x73ynthetic'</ScRiPt></DIV>`, true},
		{"application/xhtml+xml", `<html><body OnClick="go()"/></html>`, true},
		{"image/svg+xml", `<svg><a xlink:href="JaVaScRiPt:go()"/></svg>`, true},
		{"text/html", `<svg><title/><script>go()</script></svg>`, true},
		{"text/html", `<textarea><script>example()</script></textarea>`, false},
		{"text/html", `<p title="onload=example">script documentation</p>`, false},
	} {
		doc := Tape{Script: []Step{{HTTP: &HTTP{Body: tc.body, Headers: map[string]string{"Content-Type": tc.media}}}}}
		if _, err := PrepareExport(doc, false); (err != nil) != (tc.media == "image/svg+xml") {
			t.Errorf("unsigned markup policy changed for %s", tc.media)
		}
		doc.Script[0].HTTP.Signing = &signing.Config{Mode: "preserve"}
		_, err := PrepareExport(doc, true)
		var blocked *ExportBlockedError
		if tc.blocked && (!errors.As(err, &blocked) || blocked.Kind != "unscannable_script") || !tc.blocked && err != nil {
			t.Errorf("unexpected script screening for %s", tc.media)
		}
	}
}

// N9: the TLS handshake completes before reading the key for the opaque delivery.
// R1: an invalid old header must not prevent acquisition of the connection.
func TestGD245N9PassthroughSignsAfterHandshake(t *testing.T) {
	const env = "GD245_TUNNEL_KEY"
	initial, rotated := strings.Repeat("initial-", 3), strings.Repeat("rotated-", 3)
	t.Setenv(env, initial)
	store := tlsmitm.Store{Dir: filepath.Join(t.TempDir(), "ca")}
	ca, err := store.Init(false)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tlsmitm.NewMinter(ca, 1, time.Hour).For("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	var handshakes atomic.Int32
	delivered := make(chan struct{}, 1)
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if handshakes.Load() != 1 {
			t.Error("inner request was sent after the signing key disappeared")
		} else {
			stamp, digest, ok := strings.Cut(strings.TrimPrefix(r.Header.Get("Stripe-Signature"), "t="), ",v1=")
			mac := hmac.New(sha256.New, []byte(rotated))
			_, _ = mac.Write([]byte(stamp + "."))
			if !ok || digest != hex.EncodeToString(mac.Sum(nil)) {
				t.Error("inner request did not use the key available after acquisition")
			}
			delivered <- struct{}{}
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	upstream.TLS = &tls.Config{Certificates: []tls.Certificate{*cert}, GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
		key := rotated
		if handshakes.Add(1) != 1 {
			key = ""
		}
		if err := os.Setenv(env, key); err != nil {
			return nil, err
		}
		return nil, nil
	}}
	upstream.StartTLS()
	doc := Tape{Version: 2, Target: upstream.URL, TLSMITM: true, UpstreamAllow: []string{"127.0.0.1"}, TLSPassthrough: []string{"127.0.0.1"},
		Script: []Step{{HTTP: &HTTP{
			URL: strings.Replace(upstream.URL, "://", "://fixture@", 1), Signing: &signing.Config{Scheme: "stripe", SecretEnv: env},
			Headers: map[string]string{"Stripe-Signature": "old\nplaceholder"},
		}}},
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if results, _, err := RunWithOptions(ctx, doc, "", store.Dir); err != nil || len(results) != 0 || len(delivered) != 1 {
		t.Fatal("fresh opaque delivery did not complete")
	}
	results, _, err := RunWithOptions(ctx, doc, "", store.Dir)
	if err != nil || len(results) != 1 || len(results[0].Failures) != 1 || results[0].Failures[0] != signing.MissingSecret+": "+env {
		t.Fatal("opaque delivery did not fail closed with the missing-key category")
	}
}
