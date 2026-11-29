package tape

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
)

func TestGD248_U1_UntypedScriptBodyScreensDecodedText(t *testing.T) {
	credential := "gh" + "p_" + strings.Repeat("A", 36)
	body := "--not a multipart delimiter\n" + base64.StdEncoding.EncodeToString([]byte(credential))
	in := Tape{Script: []Step{{HTTP: &HTTP{Body: body}}}}
	for _, redact := range []bool{false, true} {
		var blocked *ExportBlockedError
		if _, err := PrepareExport(in, redact); !errors.As(err, &blocked) || blocked.Kind != "github" {
			t.Fatal("decoded credential was not blocked")
		}
	}
}

func TestGD248_U2_EncodedJSONScreensUnescapedStrings(t *testing.T) {
	text := `{"value":"\u0073k_live_` + strings.Repeat("A", 24) + `"}`
	body := `{"attachment":"` + base64.StdEncoding.EncodeToString([]byte(text)) + `"}`
	in := Tape{Cassettes: []Cassette{{
		Request:  CassetteRequest{Method: "GET", Path: "/"},
		Response: CassetteResponse{Status: 200, Headers: map[string]string{"Content-Type": "application/json"}, Body: body},
	}}}
	for _, redact := range []bool{false, true} {
		var blocked *ExportBlockedError
		if _, err := PrepareExport(in, redact); !errors.As(err, &blocked) || blocked.Kind != "stripe" {
			t.Fatal("escaped credential in decoded JSON was not blocked")
		}
	}
}

func TestGD248_U3_EmptyHTMLCharsetDoesNotHideLaterDeclaration(t *testing.T) {
	for _, body := range []string{
		`<meta charset=" "><meta charset="iso-2022-jp">`,
		`<meta http-equiv="content-type" content="text/html; charset=''; charset=iso-2022-jp">`,
	} {
		if _, _, err := scanBodyText(body, "text/html", "$.body", false); err == nil {
			t.Fatal("unsupported HTML encoding accepted after empty declaration")
		}
	}
}

func TestGD248_U6_VisibleXHTMLExcludesIframe(t *testing.T) {
	credential := "gh" + "p_" + strings.Repeat("Z", 32)
	body := `<html xmlns="http://www.w3.org/1999/xhtml"><body>` + credential[:2] + `<iframe>noise</iframe>` + credential[2:] + `</body></html>`
	for _, redact := range []bool{false, true} {
		if _, _, err := scanBodyText(body, "application/xhtml+xml", "$.body", redact); err == nil {
			t.Fatal("visible XHTML credential accepted across iframe")
		}
	}
}

func TestGD248_U11_DenseSSEMatches(t *testing.T) {
	prefix := "rk_" + "live_"
	body := strings.Repeat(": "+prefix+strings.Repeat("Z", 24)+"\n", 512) + "\n"
	out, changed, err := scanBodyText(body, "text/event-stream", "$.body", true)
	if err != nil || !changed || strings.Contains(out, prefix) {
		t.Fatal("dense SSE credentials were not redacted")
	}
}
