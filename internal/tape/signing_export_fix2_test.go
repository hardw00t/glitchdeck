package tape

import (
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

func TestSigningExportBlocksOriginalSSEEventBeforeRedaction(t *testing.T) {
	first := "sk-ant-" + strings.Repeat("a", 24)
	second := "event-" + "suffix"
	secret := first + "\n" + second + "\n"
	t.Setenv("EXPORT_FIX2_SSE", secret)
	var sensitive signing.Sensitive
	if !(signing.Config{SecretEnv: "EXPORT_FIX2_SSE"}).Apply(http.Header{}, nil, &sensitive) {
		t.Fatal("signing setup failed")
	}
	doc := Tape{Script: []Step{{HTTP: &HTTP{Headers: map[string]string{"Content-Type": "text/event-stream"}, Body: "data: " + first + "\ndata: " + second + "\n\n"}}}}
	_, err := PrepareExport(doc.WithSigningProtection(&sensitive), true)
	var blocked *ExportBlockedError
	if !errors.As(err, &blocked) || blocked.Kind != "signing_material" {
		t.Fatal("original SSE event was not blocked as signing material")
	}
}

func TestSigningExportBlocksOriginalMIMEHeaderBeforeRedaction(t *testing.T) {
	header := `attachment; filename="` + "sk-ant-" + strings.Repeat("b", 24) + `"`
	t.Setenv("EXPORT_FIX2_HEADER", header)
	var sensitive signing.Sensitive
	if !(signing.Config{SecretEnv: "EXPORT_FIX2_HEADER"}).Apply(http.Header{}, nil, &sensitive) {
		t.Fatal("signing setup failed")
	}
	doc := Tape{Script: []Step{{HTTP: &HTTP{Headers: map[string]string{"Content-Disposition": header}}}}}
	_, err := PrepareExport(doc.WithSigningProtection(&sensitive), true)
	var blocked *ExportBlockedError
	if !errors.As(err, &blocked) || blocked.Kind != "signing_material" {
		t.Fatal("original MIME header was not blocked as signing material")
	}
}

func TestSigningExportBlocksDecodedCassetteBeforeFallback(t *testing.T) {
	secret := "cassette-" + "signing-value"
	t.Setenv("EXPORT_FIX2_CASSETTE", secret)
	var sensitive signing.Sensitive
	if !(signing.Config{SecretEnv: "EXPORT_FIX2_CASSETTE"}).Apply(http.Header{}, nil, &sensitive) {
		t.Fatal("signing setup failed")
	}
	body := base64.StdEncoding.EncodeToString([]byte("\x00" + secret + "\xff"))
	doc := Tape{Cassettes: []Cassette{{Response: CassetteResponse{Body: body, BodyEncoding: "base64", UnscannableEncoding: true}}}}
	_, err := PrepareExport(doc.WithSigningProtection(&sensitive), true)
	var blocked *ExportBlockedError
	if !errors.As(err, &blocked) || blocked.Kind != "signing_material" {
		t.Fatal("decoded cassette was not blocked as signing material")
	}
	if _, err := PrepareExport(doc, true); err != nil {
		t.Fatal("unsigned cassette fallback failed")
	}
}
