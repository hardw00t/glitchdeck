package tape

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/signing"
)

func TestFreshStepSignatureFollowsLatencyFault(t *testing.T) {
	key := "whsec_" + "local-test-signing-key"
	t.Setenv("GD244_STEP_KEY", key)
	fresh := make(chan bool, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stamp, digest, _ := strings.Cut(strings.TrimPrefix(r.Header.Get("Stripe-Signature"), "t="), ",v1=")
		seconds, stampErr := strconv.ParseInt(stamp, 10, 64)
		got, digestErr := hex.DecodeString(digest)
		mac := hmac.New(sha256.New, []byte(key))
		_, _ = io.WriteString(mac, stamp+".")
		_, bodyErr := io.Copy(mac, r.Body)
		age := time.Now().Unix() - seconds
		fresh <- stampErr == nil && digestErr == nil && bodyErr == nil && age >= 0 && age <= 1 && hmac.Equal(mac.Sum(nil), got)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	doc := Tape{Version: 2, Target: upstream.URL, UpstreamAllow: []string{"127.0.0.1"},
		Rules:  []fault.Rule{{ID: "delay", Enabled: true, Fault: fault.Fault{Type: "latency-wave", Params: map[string]any{"base_ms": 2200}}}},
		Script: []Step{{HTTP: &HTTP{Method: http.MethodPost, Path: "/", Body: "payload", Signing: &signing.Config{Scheme: "stripe", SecretEnv: "GD244_STEP_KEY"}}}},
	}
	results, report, err := RunWithReport(ctx, doc, "")
	if err != nil || len(results) != 0 || report.Rules["delay"].Applied != 1 {
		t.Fatal("signed tape did not complete")
	}
	select {
	case ok := <-fresh:
		if !ok {
			t.Fatal("upstream received a stale or missing signature")
		}
	default:
		t.Fatal("signed request did not reach upstream")
	}
}

func TestFinalRunErrorScreensObservedSigningMaterial(t *testing.T) {
	digest := strings.Repeat("a1", 32)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fail" {
			panic(http.ErrAbortHandler)
		}
		w.Header().Set("Stripe-Signature", "t="+"1700000000,v1="+digest)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	doc := Tape{Version: 2, Target: upstream.URL, UpstreamAllow: []string{"127.0.0.1"},
		Script: []Step{{HTTP: &HTTP{Path: "/"}}, {Name: digest, HTTP: &HTTP{Path: "/fail"}}},
	}
	_, _, err := RunWithReport(ctx, doc, "")
	if !errors.Is(err, io.EOF) {
		t.Fatal("transport failure lost its category")
	}
	if strings.Contains(err.Error(), digest) {
		t.Fatal("final run diagnostic contains observed signing material")
	}
}

func TestProxyDebugRefusedWithoutSigning(t *testing.T) {
	t.Setenv("GODEBUG", "http2debug=2")
	_, _, err := RunWithReport(t.Context(), Tape{Version: 2, Target: "demo"}, "")
	if !errors.Is(err, signing.ErrHTTP2Debug) {
		t.Fatal("unsigned tape started a proxy with HTTP/2 debug logging enabled")
	}
}

func TestTapeRegistersFreshKeysBeforeAnyStep(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic(http.ErrAbortHandler)
	}))
	defer upstream.Close()
	const env = "GD244_PRESTART_KEY"
	key := "whsec_" + "local-prestart-key"
	t.Setenv(env, key)
	freshRule := fault.Rule{ID: "delivery", Fault: fault.Fault{Type: "dup-webhook", Params: map[string]any{
		"signing": map[string]any{"scheme": "stripe", "secret_env": env},
	}}}
	for _, source := range []string{"step", "rule", "config change", "preserve"} {
		t.Run(source, func(t *testing.T) {
			doc := Tape{Version: 2, Target: upstream.URL, UpstreamAllow: []string{"127.0.0.1"},
				Script: []Step{{Name: key, HTTP: &HTTP{Path: "/fail"}}},
			}
			switch source {
			case "step", "preserve":
				config := signing.Config{Scheme: "stripe", SecretEnv: env}
				if source == "preserve" {
					config.Mode = "preserve"
				}
				doc.Script = append(doc.Script, Step{HTTP: &HTTP{Path: "/later", Signing: &config}})
			case "rule":
				doc.Rules = []fault.Rule{freshRule}
			case "config change":
				rule := freshRule
				rule.Enabled = true
				doc.ConfigChanges = []ConfigChange{{BeforeSeq: 2, Rules: []fault.Rule{rule}}}
			}
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			_, report, err := RunWithReport(ctx, doc, "")
			if err == nil || report.RequestsTotal != 1 {
				t.Fatal("first step did not fail before the later configuration ran")
			}
			if strings.Contains(err.Error(), key) != (source == "preserve") {
				t.Fatal("final diagnostic did not respect configured fresh keys")
			}
		})
	}
}
