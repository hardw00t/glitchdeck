package tape

import (
	"errors"
	"testing"
)

func requireGD2426UnscannableRange(t *testing.T, in Tape) Tape {
	t.Helper()
	_, err := PrepareExport(in, false)
	var blocked *ExportBlockedError
	if !errors.As(err, &blocked) || blocked.Kind != "unscannable_encoding" {
		t.Errorf("plain export should reject the range: %v", err)
	}
	out, err := PrepareExport(in, true)
	if err != nil || !out.Redacted {
		t.Fatalf("redacted export should replace the body: %v", err)
	}
	return out
}

func TestGD2426UntypedMultipartByteRange(t *testing.T) {
	secret := "opaque " + "fixture"
	body := "--fixture\r\nContent-Range: bytes 14-35/64\r\n\r\nfixture," + secret + "\r\n--fixture--\r\n"
	in := Tape{Cassettes: []Cassette{{Response: CassetteResponse{Status: 206, Headers: map[string]string{"Content-Type": "multipart/byteranges; boundary=fixture"}, Body: body}}}}
	out := requireGD2426UnscannableRange(t, in)
	if out.Cassettes[0].Response.Body != "REDACTED" {
		t.Error("redacted export retained the untyped range")
	}
}

func TestGD2426MultipartRangeDeclarations(t *testing.T) {
	secret := "opaque " + "fixture"
	for _, tc := range []struct{ name, headers, want string }{
		{"empty before populated", "Content-Range:\r\ncOnTeNt-RaNgE: bytes 14-35/64\r\n", "unscannable_encoding"},
		{"duplicate populated", "Content-Range: bytes 14-35/64\r\nContent-Range: bytes 14-35/64\r\n", "unscannable_encoding"},
		{"empty", "Content-Range: \t\r\n", "unscannable_encoding"},
		{"partial CSV", "Content-Range: bytes 14-35/64\r\n", "unsupported_encoding"},
		{"complete CSV", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := "--fixture\r\nContent-Type: text/csv\r\n" + tc.headers + "\r\nfixture," + secret + "\r\n--fixture--\r\n"
			in := Tape{Script: []Step{{HTTP: &HTTP{Method: "PUT", Path: "/upload", Headers: map[string]string{"Content-Type": "multipart/mixed; boundary=fixture"}, Body: body}}}}
			if tc.want == "unscannable_encoding" {
				out := requireGD2426UnscannableRange(t, in)
				if out.Script[0].HTTP.Body != "REDACTED" {
					t.Error("redacted export retained the malformed range")
				}
				return
			}
			if tc.want != "" {
				requireGD2426Blocked(t, in, tc.want)
				return
			}
			out, err := PrepareExport(in, true)
			if err != nil || out.Script[0].HTTP.Body != body {
				t.Errorf("complete part changed: %v", err)
			}
		})
	}
}
