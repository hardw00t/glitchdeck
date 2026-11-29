package tape

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

func TestGD247_R2_CompressedBase64(t *testing.T) {
	secret := "sk-ant-" + strings.Repeat("Z", 32)
	for _, format := range []string{"gzip", "zlib"} {
		t.Run(format, func(t *testing.T) {
			var buf bytes.Buffer
			if format == "gzip" {
				w := gzip.NewWriter(&buf)
				_, _ = w.Write([]byte(secret))
				_ = w.Close()
			} else {
				w := zlib.NewWriter(&buf)
				_, _ = w.Write([]byte(secret))
				_ = w.Close()
			}
			payload := base64.StdEncoding.EncodeToString(buf.Bytes())
			for _, redact := range []bool{false, true} {
				out, _, err := scanText(payload, "$.body", redact)
				if err == nil && strings.Contains(out, payload) {
					t.Fatal("compressed credential was retained")
				}
			}
		})
	}
}

func TestGD247_R2_TruncatedCompressedBase64(t *testing.T) {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, _ = w.Write([]byte("ordinary payload"))
	_ = w.Close()
	payload := base64.StdEncoding.EncodeToString(buf.Bytes()[:buf.Len()-4])
	if _, _, err := scanText(payload, "$.body", false); err == nil {
		t.Fatal("truncated compressed payload was retained")
	}
}

func TestGD247_R2_RawDeflate(t *testing.T) {
	secret := "sk-ant-" + strings.Repeat("Z", 32)
	for _, value := range []string{secret, "ordinary payload with no credentials"} {
		var buf bytes.Buffer
		w, _ := flate.NewWriter(&buf, flate.DefaultCompression)
		_, _ = w.Write([]byte(value))
		_ = w.Close()
		payload := base64.StdEncoding.EncodeToString(buf.Bytes())
		_, _, err := scanText(payload, "$.body", false)
		if (err != nil) != (value == secret) {
			t.Fatal("raw deflate scan returned incorrect result")
		}
	}
	var registry signing.Sensitive
	private := strings.Repeat("ab", 32)
	registry.ObserveHeader(http.Header{"Stripe-Signature": []string{"v1=" + private}})
	var buf bytes.Buffer
	w, _ := flate.NewWriter(&buf, flate.DefaultCompression)
	_, _ = w.Write([]byte(private))
	_ = w.Close()
	budget := scanBudget{remaining: 64 << 20, sensitive: &registry}
	if _, _, err := scanTextDepth(base64.StdEncoding.EncodeToString(buf.Bytes()), "$.body", false, 0, &budget); err == nil {
		t.Fatal("raw deflate signing material was retained")
	}
}

func TestGD247_R2_TruncatedRawDeflate(t *testing.T) {
	var buf bytes.Buffer
	w, _ := flate.NewWriter(&buf, flate.NoCompression)
	_, _ = w.Write([]byte(strings.Repeat("ordinary text ", 5)))
	_ = w.Close()
	payload := base64.StdEncoding.EncodeToString(buf.Bytes()[:buf.Len()-8])
	if _, _, err := scanText(payload, "$.body", false); err == nil {
		t.Fatal("truncated raw deflate payload was retained")
	}
}

func TestGD247_R2_OrdinaryCompressedBase64(t *testing.T) {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, _ = w.Write([]byte("ordinary payload"))
	_ = w.Close()
	payload := base64.StdEncoding.EncodeToString(buf.Bytes())
	if result, changed, err := scanText(payload, "$.body", false); err != nil || changed || result != payload {
		t.Fatal("ordinary compressed payload was not preserved")
	}
}

func TestGD247_R2_FoldedAndTrailingDeflate(t *testing.T) {
	secret := "sk-ant-" + strings.Repeat("Z", 32)
	var buf bytes.Buffer
	w, _ := flate.NewWriter(&buf, flate.DefaultCompression)
	_, _ = w.Write([]byte(secret))
	_ = w.Close()
	payload := base64.StdEncoding.EncodeToString(buf.Bytes())
	folded := payload[:8] + "\r\n " + payload[8:]
	withTrailing := base64.StdEncoding.EncodeToString(append(buf.Bytes(), []byte("trailing")...))
	for _, input := range []string{folded, withTrailing, "ordinary " + payload} {
		if _, _, err := scanText(input, "$.body", false); err == nil {
			t.Fatal("compressed credential was retained")
		}
	}
}

func TestGD247_R2_ShortCompressionHeaders(t *testing.T) {
	for _, data := range [][]byte{{0x1f, 0x8b}, {0x78, 0x9c}} {
		if _, _, err := scanText(base64.RawStdEncoding.EncodeToString(data), "$.body", false); err == nil {
			t.Fatal("incomplete compression header was retained")
		}
	}
}

func TestGD247_R2_CompressedHTML(t *testing.T) {
	secret := "sk-ant-" + strings.Repeat("Z", 32)
	body := "<span>" + secret[:4] + "</span><span>" + secret[4:] + "</span>"
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	_, _ = w.Write([]byte(body))
	_ = w.Close()
	if _, _, err := scanText(base64.StdEncoding.EncodeToString(buf.Bytes()), "$.body", false); err == nil {
		t.Fatal("compressed rendered credential was retained")
	}
}
func TestGD247_R3_AssertionCredentialScreening(t *testing.T) {
	secret := "sk-ant-" + strings.Repeat("Z", 32)

	doc := Tape{Version: 2, Target: "demo", Assertions: []Assertion{{Name: "check", HTTPGet: "/api/state", JSONEq: map[string]any{"missing": secret}}}}
	results, _, err := RunWithTLS(context.Background(), doc, "", "", false)
	if err != nil || len(results) != 1 || len(results[0].Failures) == 0 {
		t.Fatal("assertion did not produce a mismatch")
	}
	if strings.Contains(strings.Join(results[0].Failures, " "), secret) {
		t.Fatal("assertion exposed credential")
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"x":"` + secret + `"}`))
	}))
	defer server.Close()
	doc = Tape{Version: 1, Target: server.URL, Assertions: []Assertion{{HTTPGet: "/", JSONEq: map[string]any{"x": "ordinary"}}}}
	results, _, err = RunWithTLS(context.Background(), doc, "", "", false)
	if err != nil || len(results) != 1 || len(results[0].Failures) == 0 || strings.Contains(strings.Join(results[0].Failures, " "), secret) {
		t.Fatal("actual assertion value was exposed")
	}
}

func TestGD247_R11_HTMLJoined(t *testing.T) {
	secret := "sk-ant-" + strings.Repeat("Z", 32)
	for _, body := range []string{
		"<div>" + secret[:4] + "<b>" + secret[4:] + "</b></div>",
		"<div>" + secret[:4] + "<wbr>" + secret[4:] + "</div>",
	} {
		for _, redact := range []bool{false, true} {
			if _, _, err := scanBodyText(body, "text/html", "$.body", redact); err == nil {
				t.Fatal("joined HTML credential was retained")
			}
		}
	}
}

func TestGD247_R12_CalendarFold(t *testing.T) {
	secret := "sk-ant-" + strings.Repeat("Z", 32)
	for _, ending := range []string{"\r\n", "\n"} {
		body := "BEGIN:VCALENDAR" + ending + "SUMMARY:" + secret[:4] + ending + " " + secret[4:] + ending + "END:VCALENDAR" + ending
		for _, media := range []string{"text/calendar", ""} {
			for _, redact := range []bool{false, true} {
				if _, _, err := scanBodyText(body, media, "$.body", redact); err == nil {
					t.Fatal("folded calendar credential was retained")
				}
			}
		}
	}
}
