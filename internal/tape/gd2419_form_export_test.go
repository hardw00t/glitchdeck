package tape

import (
	"encoding/base64"
	"errors"
	"mime/quotedprintable"
	"net/url"
	"strings"
	"testing"
)

func TestGD2419ExportDecodedFormURLs(t *testing.T) {
	const multipartType = "multipart/form-data; boundary=b"
	multipart := func(headers, value string) string {
		return "--b\r\nContent-Disposition: form-data; name=next" + headers + "\r\n\r\n" + value + "\r\n--b--\r\n"
	}
	encodeForm := func(value string) string {
		return base64.StdEncoding.EncodeToString([]byte("next=" + url.QueryEscape(value)))
	}
	marker := "form-" + "fixture"
	var wireUTF16 strings.Builder
	qp := quotedprintable.NewWriter(&wireUTF16)
	utf16 := []byte{0xff, 0xfe}
	for _, b := range []byte("callback?code=" + marker) {
		utf16 = append(utf16, b, 0)
	}
	if _, err := qp.Write(utf16); err != nil {
		t.Fatal(err)
	}
	if err := qp.Close(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, media, body string
		blocked           bool
	}{
		{"multipart default text", multipartType, multipart("", "callback?code="+marker), true},
		{"multipart custom text", multipartType, multipart("\r\nContent-Type: text/custom", "callback?code="+marker), true},
		{"multipart decoded text", multipartType, multipart("\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: quoted-printable", "callback?code=3D"+marker), true},
		{"multipart decoded charset", multipartType, multipart("\r\nContent-Type: text/plain; charset=utf-16le\r\nContent-Transfer-Encoding: quoted-printable", wireUTF16.String()), true},
		{"multipart text attachment", multipartType, multipart("; filename=note.txt\r\nContent-Type: text/plain", "callback?code="+marker), false},
		{"plain form callback", "text/plain", "label=ordinary\r\nnext=callback?code=" + marker + "\r\n", true},
		{"plain form prose", "text/plain", "next=an ordinary note?code=" + marker, false},
		{"base64 with callback", "text/plain", encodeForm("callback#access_token=" + marker), true},
		{"base64 with ordinary form", "text/plain", encodeForm("callback?view=ordinary"), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, redact := range []bool{false, true} {
				in := Tape{Script: []Step{{HTTP: &HTTP{Body: tc.body, Headers: map[string]string{"Content-Type": tc.media}}}}}
				out, err := PrepareExport(in, redact)
				if tc.blocked {
					var blocked *ExportBlockedError
					if !errors.As(err, &blocked) || blocked.Kind != "credential_form" {
						t.Errorf("redact=%v: expected credential form rejection, got %v", redact, err)
					}
				} else if err != nil || out.Script[0].HTTP.Body != tc.body {
					t.Errorf("redact=%v: ordinary form changed or blocked: %v", redact, err)
				}
			}
		})
	}
}
