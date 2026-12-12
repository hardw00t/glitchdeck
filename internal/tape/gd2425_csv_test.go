package tape

import (
	"errors"
	"testing"
)

func TestGD2425CSVScreeningBoundaries(t *testing.T) {
	secret := "opaque fixture " + "phrase"
	for _, tc := range []struct {
		name, body, blocked string
		status              int
	}{
		{"AK2 authorization", "user,Authorization\r\nfixture," + secret + "\r\n", "credential_form", 200},
		{"AK2 Emby", "user,\" X-Emby-Authorization \"\nfixture," + secret + "\n", "credential_form", 200},
		{"AK3 delimiter directive", "\ufeffsep=;\r\nuser;password\r\nfixture;" + secret + "\r\n", "unsupported_encoding", 200},
		{"AK4 partial response", "fixture," + secret + "\r\n", "unsupported_encoding", 206},
		{"AK5 lone CR", "user,password\rfixture," + secret + "\r", "unsupported_encoding", 200},
		{"AK5 quoted CR", "user,note\r\nfixture,\"first\rsecond\"\r\n", "", 200},
		{"AK2 empty authorization", "user,Authorization\nfixture,\n", "", 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			headers := map[string]string{"content-type": "text/csv; charset=utf-8"}
			if tc.status == 206 {
				headers["Content-Range"] = "bytes 15-44/60"
				headers["Content-Encoding"] = "identity"
			}
			in := Tape{Cassettes: []Cassette{{Response: CassetteResponse{Status: tc.status, Headers: headers, Body: tc.body}}}}
			for _, redact := range []bool{false, true} {
				out, err := PrepareExport(in, redact)
				if tc.blocked != "" {
					var blocked *ExportBlockedError
					if !errors.As(err, &blocked) || blocked.Kind != tc.blocked {
						t.Errorf("wanted %s (redact=%v): %v", tc.blocked, redact, err)
					}
				} else if err != nil || out.Cassettes[0].Response.Body != tc.body {
					t.Errorf("ordinary CSV changed (redact=%v): %v", redact, err)
				}
			}
		})
	}
}
