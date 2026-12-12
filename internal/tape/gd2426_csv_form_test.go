package tape

import (
	"errors"
	"testing"
)

func requireGD2426Blocked(t *testing.T, in Tape, kind string) {
	t.Helper()
	for _, redact := range []bool{false, true} {
		_, err := PrepareExport(in, redact)
		var blocked *ExportBlockedError
		if !errors.As(err, &blocked) || blocked.Kind != kind {
			t.Errorf("export (redact=%v): want %s, got %v", redact, kind, err)
		}
	}
}

func TestGD2426CSVDialects(t *testing.T) {
	secret := "opaque " + "fixture"
	for _, tc := range []struct{ name, body, blocked string }{
		{"semicolon", "user;password\nfixture;" + secret, "credential_form"},
		{"tab", "user\tpassword\nfixture\t" + secret, "credential_form"},
		{"quoted semicolon", "\"user, label\";\"password\"\nfixture;" + secret, "credential_form"},
		{"ambiguous", "first,last;password\nfixture,name;" + secret, "unsupported_encoding"},
		{"ambiguous without credentials", "first,last;label\nfixture,name;note", ""},
		{"quoted comma is not ambiguous", "user,\"password\",\"region;label\"\nfixture,,east", ""},
		{"empty semicolon password", "user;password\nfixture;", ""},
		{"ordinary tab", "user\tlabel\nfixture\tpublic", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := Tape{Cassettes: []Cassette{{Response: CassetteResponse{Status: 200, Headers: map[string]string{"Content-Type": "text/csv"}, Body: tc.body}}}}
			if tc.blocked != "" {
				requireGD2426Blocked(t, in, tc.blocked)
				return
			}
			for _, redact := range []bool{false, true} {
				out, err := PrepareExport(in, redact)
				if err != nil || out.Cassettes[0].Response.Body != tc.body {
					t.Errorf("ordinary CSV changed (redact=%v): %v", redact, err)
				}
			}
		})
	}
}

func TestGD2426MultipartCSVRange(t *testing.T) {
	secret := "opaque " + "fixture"
	body := "--fixture\r\nContent-Type: text/csv\r\nContent-Range: bytes 14-35/64\r\n\r\nfixture," + secret + "\r\n" +
		"--fixture\r\nContent-Type: text/csv\r\nContent-Range: bytes 40-49/64\r\n\r\nother,row\r\n--fixture--\r\n"
	in := Tape{Cassettes: []Cassette{{Response: CassetteResponse{Status: 206, Headers: map[string]string{"Content-Type": "multipart/byteranges; boundary=fixture"}, Body: body}}}}
	requireGD2426Blocked(t, in, "unsupported_encoding")
}

func TestGD2426CSVRangeUpload(t *testing.T) {
	secret := "opaque " + "fixture"
	req := &HTTP{Method: "PUT", Path: "/upload", Headers: map[string]string{"Content-Type": "text/csv; charset=utf-8", "cOnTeNt-RaNgE": "bytes 14-35/64"}, Body: "fixture," + secret + "\n"}
	in := Tape{Script: []Step{{HTTP: req}}}
	requireGD2426Blocked(t, in, "unsupported_encoding")
	delete(req.Headers, "cOnTeNt-RaNgE")
	req.Body = "user,label\nfixture,public\n"
	out, err := PrepareExport(in, true)
	if err != nil || out.Script[0].HTTP.Body != req.Body {
		t.Errorf("ordinary full upload changed: %v", err)
	}
}

func TestGD2426PasswdFormExport(t *testing.T) {
	secret := "ordinary" + "-fixture"
	in := Tape{Script: []Step{{HTTP: &HTTP{Method: "POST", Path: "/login", Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, Body: "user=fixture&%70asswd=" + secret}}}}
	requireGD2426Blocked(t, in, "credential_form")
}
