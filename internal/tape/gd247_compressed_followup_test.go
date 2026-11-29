package tape

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"encoding/base64"
	"strings"
	"testing"
)

func TestGD247_S2_EncodedUnsupportedFormats(t *testing.T) {
	for _, data := range []string{"\xfd7zXZ\x00", "BZh123456", "\x28\xb5\x2f\xfd1234", "PK\x03\x041234", "%PDF-1234"} {
		budget := scanBudget{remaining: 1 << 20}
		if err := budget.checkSigningBase64(base64.StdEncoding.EncodeToString([]byte(data)), "body", 0); err == nil {
			t.Fatal("encoded unsupported format accepted")
		}
	}
}

func TestGD247_S3_RawDeflateTrailingBytes(t *testing.T) {
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.DefaultCompression)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte("ordinary printable content for compression"))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	clean := scanBudget{remaining: 1 << 20}
	if _, err := clean.checkCompressed(buf.String(), "body", 0, true); err != nil {
		t.Fatal("valid raw deflate rejected")
	}
	data := append(buf.Bytes(), 0x42)
	budget := scanBudget{remaining: 1 << 20}
	if _, err := budget.checkCompressed(string(data), "body", 0, true); err == nil {
		t.Fatal("raw deflate with trailing bytes accepted")
	}
	short := base64.StdEncoding.EncodeToString([]byte{0x73, 0x04, 0x00, 0x42})
	budget = scanBudget{remaining: 1 << 20}
	if err := budget.checkSigningBase64(short, "body", 0); err == nil {
		t.Fatal("short encoded raw deflate with trailing bytes accepted")
	}
}

func TestGD247_S11_GzipTextZlibCollision(t *testing.T) {
	for _, secret := range []bool{false, true} {
		text := "x^ordinary text "
		if secret {
			text += "gh" + "p_" + strings.Repeat("Q", 36)
		}
		var buf bytes.Buffer
		w := gzip.NewWriter(&buf)
		_, _ = w.Write([]byte(text))
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		budget := scanBudget{remaining: 1 << 20}
		if _, _, err := scanExportBodyBytes(buf.String(), "", "", "", "", "body", false, 0, &budget); err == nil {
			t.Fatal("gzip body with zlib-like text accepted")
		}
		budget = scanBudget{remaining: 1 << 20}
		if _, err := budget.checkCompressed(buf.String(), "body", 0, true); (err != nil) != secret {
			t.Fatal("embedded gzip text collision scanned incorrectly")
		}
	}
	var compressed bytes.Buffer
	w := gzip.NewWriter(&compressed)
	_, _ = w.Write([]byte("x = 1"))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	in := Tape{Script: []Step{{HTTP: &HTTP{Body: compressed.String()}}}}
	out, err := PrepareExport(in, false)
	if err != nil {
		t.Fatal("clean compressed text rejected")
	}
	if err := Encode(&bytes.Buffer{}, out); err != nil {
		t.Fatal("prepared text could not be encoded")
	}
	budget0 := scanBudget{remaining: 1 << 20}
	if _, _, err := scanExportBodyBytes(compressed.String(), "", "", "", "", "body", false, 0, &budget0); err != nil {
		t.Fatal("clean gzip text rejected")
	}
	compressed.Reset()
	w = gzip.NewWriter(&compressed)
	_, _ = w.Write([]byte("x^ordinary text"))
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := PrepareExport(Tape{Script: []Step{{HTTP: &HTTP{Body: compressed.String()}}}}, false); err == nil {
		t.Fatal("gzip body with zlib-like text accepted")
	}
	budget := scanBudget{remaining: 1 << 20}
	if _, _, err := scanExportBodyBytes("x^ordinary text", "", "deflate", "", "", "body", false, 0, &budget); err == nil {
		t.Fatal("declared invalid zlib stream accepted")
	}
	budget = scanBudget{remaining: 1 << 20}
	if _, _, err := scanExportBodyBytes("x dictionary bytes", "", "", "", "", "body", false, 0, &budget); err == nil {
		t.Fatal("zlib dictionary stream accepted as text")
	}
}
