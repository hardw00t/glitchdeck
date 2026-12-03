package tape

import (
	"strings"
	"testing"
)

func TestGD2425AK1ArmorExportBoundary(t *testing.T) {
	const label = "PGP PRIVATE KEY BLOCK"
	begin, end := "-----BEGIN "+label+"-----", "-----END "+label+"-----"
	payload := "Zml4dHVy" + "ZWtleWRhdGE="
	for _, tc := range []struct{ name, body, want string }{
		{"comment", begin + "\nComment: " + end + "\n\n" + payload + "\n" + end + "\nsafe", "REDACTED\nsafe"},
		{"suffix", begin + "\n" + end + " suffix\n" + payload + "\n" + end + "\nsafe", "REDACTED\nsafe"},
		{"crlf", begin + "\r\n" + payload + "\r\n" + end + "\r\nsafe", "REDACTED\r\nsafe"},
		{"encoded apparent close", begin + "\nComment: %0A" + end + "\n\n" + payload + "\n" + end + "\nsafe", "REDACTED\nsafe"},
		{"missing close", begin + "\nComment: " + end + "\n\n" + payload, ""},
		{"mismatched close", begin + "\n-----END PRIVATE KEY-----\n" + payload + "\n" + end, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := Tape{Cassettes: []Cassette{{Response: CassetteResponse{Body: tc.body}}}}
			out, err := PrepareExport(in, true)
			if err != nil {
				if tc.want != "" {
					t.Fatal(err)
				}
				return
			}
			got := out.Cassettes[0].Response.Body
			if strings.Contains(got, payload) || tc.want != "" && got != tc.want {
				t.Fatal("export did not remove exactly the private armor or withhold the ambiguous body")
			}
		})
	}
}
