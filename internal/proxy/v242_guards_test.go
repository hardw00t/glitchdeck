package proxy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestResetSealsCassetteFailure(t *testing.T) {
	const env = "GD_CASSETTE_TEST_KEY"
	key := strings.Repeat("q", 24)
	t.Setenv(env, key)
	p := New(nil, fault.Config{}, nil)
	defer p.Close()
	p.failCassette("cassette_miss", http.MethodGet, "/"+key)
	(signing.Config{SecretEnv: env}).ObserveSecret(p.SigningSensitive())
	p.Reset()
	err, ok := p.CassetteFailure().(*CassetteError)
	if !ok || err.Kind != "cassette_miss" || err.Method != http.MethodGet || err.Path != "" {
		t.Fatal("reset did not preserve the cassette verdict and seal its sensitive path")
	}
}

func TestPreviewRejectsAmbiguousTransferEncoding(t *testing.T) {
	for _, tc := range []struct {
		name string
		work func(http.Header)
		want bool
	}{
		{"identity", func(h http.Header) { h.Set("Content-Transfer-Encoding", " Identity ") }, true},
		{"7bit", func(h http.Header) { h.Set("Content-Transfer-Encoding", "7bit") }, true},
		{"8bit", func(h http.Header) { h.Set("Content-Transfer-Encoding", "8bit") }, true},
		{"opaque", func(h http.Header) { h.Set("Content-Transfer-Encoding", "base64") }, false},
		{"repeated", func(h http.Header) { h["Content-Transfer-Encoding"] = []string{"identity", "7bit"} }, false},
		{"list", func(h http.Header) { h.Set("Content-Transfer-Encoding", "identity, 7bit") }, false},
		{"empty", func(h http.Header) { h.Set("Content-Transfer-Encoding", "") }, false},
		{"ambiguous content type", func(h http.Header) { h.Add("Content-Type", "text/plain; charset=utf-16") }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/", nil)
			r.Header.Set("Content-Type", "text/plain")
			tc.work(r.Header)
			if got, _, _ := scannablePreview(r); got != tc.want {
				t.Fatal("wrong preview admission decision")
			}
		})
	}
}

func TestHistoryRescreensDecodedBodyPreview(t *testing.T) {
	bus := telemetry.New()
	p := New(nil, fault.Config{}, bus)
	defer p.Close()
	digest := strings.Repeat("d", 64)
	preview := `{"value":"\u0064` + digest[1:] + `","value":"ordinary"}`
	p.publishPreview(0, map[string]any{"seq": 1, "body_snippet": preview}, true, false, 0)
	p.publishPreview(0, map[string]any{"seq": 2, "body_snippet": "opaque"}, false, false, 0)
	p.publishPreview(0, map[string]any{"seq": 3, "body_snippet": strings.Repeat("x", 256)}, true, false, 0)
	p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + digest}})
	p.publishPreview(0, map[string]any{"seq": 4, "body_snippet": preview}, true, false, 0)
	p.publishPreview(0, map[string]any{"seq": 5, "body_snippet": `{"value":"\u006`}, true, false, 0)
	p.publishPreview(0, map[string]any{"seq": 6, "body_snippet": `{"value":"ordinary"}`}, true, false, 0)
	events := bus.History(0)
	if len(events) != 6 {
		t.Fatal("request evidence was lost")
	}
	for i, event := range events {
		var row struct {
			Seq     int    `json:"seq"`
			Preview string `json:"body_snippet"`
		}
		want := ""
		if i == 5 {
			want = `{"value":"ordinary"}`
		}
		if json.Unmarshal(event.Data, &row) != nil || row.Seq != i+1 || row.Preview != want {
			t.Errorf("incorrect preview screening for event %d", i+1)
		}
	}
}

func TestUnsignedSSEEncodingScreensRegisteredMaterial(t *testing.T) {
	p := New(nil, fault.Config{}, nil)
	p.SetOptions(Options{SuppressStderr: true})
	defer p.Close()
	digest := strings.Repeat("e", 64)
	rule := &fault.Rule{ID: "sse"}
	p.skipUnsupportedSSE(0, rule, digest, digest)
	p.SigningSensitive().ObserveHeader(http.Header{"Stripe-Signature": {"v1=" + digest}})
	if p.skipUnsupportedSSE(0, rule, digest, digest) != "encoding_unsupported" {
		t.Error("registered material was not replaced with the fixed category")
	}
	if p.skipUnsupportedSSE(0, rule, "ordinary", "Ordinary") != "encoding_unsupported:ordinary" {
		t.Error("ordinary unsigned diagnostic changed")
	}
	reasons := p.Stats()[rule.ID].SkipReasons
	if len(reasons) != 2 || reasons["encoding_unsupported"] != 2 || reasons["encoding_unsupported:ordinary"] != 1 {
		t.Fatal("statistics did not fold previously retained sensitive encodings into the fixed category")
	}
	const env = "GD_SSE_TEST_KEY"
	key := strings.Repeat("qR", 12)
	t.Setenv(env, key)
	(signing.Config{SecretEnv: env}).ObserveSecret(p.SigningSensitive())
	if p.skipUnsupportedSSE(0, rule, strings.ToLower(key), key) != "encoding_unsupported" {
		t.Error("encoding normalization bypassed the registry")
	}
}

func TestLiveFreshReplayRefusesHTTP2Debug(t *testing.T) {
	const env = "GD_REPLAY_TEST_KEY"
	t.Setenv(env, strings.Repeat("q", 24))
	t.Setenv("GODEBUG", "http2debug=2")
	target, _ := url.Parse("http://localhost")
	p := New(target, fault.Config{}, nil)
	defer p.Close()
	calls := 0
	p.SetOptions(Options{CassetteUpstream: func(r *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: http.StatusNoContent, Body: http.NoBody}, nil
	}})
	bindGD250Loopback(t, p)
	params := map[string]any{"signing": map[string]any{"scheme": "stripe", "secret_env": env}}
	rule := fault.Rule{ID: "fresh", Enabled: true, Fault: fault.Fault{Type: "dup-webhook", Params: params}}
	p.SetConfig(fault.Config{Rules: []fault.Rule{rule}})
	p.sendReplay(t.Context(), httptest.NewRequest(http.MethodPost, "/", nil), nil, 1, 0, &rule, params, 1, nil, "", 0)
	if calls != 0 {
		t.Fatal("fresh replay was not refused before delivery")
	}
	if stats := p.Stats()[rule.ID].Replays; stats == nil || stats.Outcomes["signing_http2_debug_enabled"] != 1 {
		t.Fatal("missing fixed signing refusal outcome")
	}
}
