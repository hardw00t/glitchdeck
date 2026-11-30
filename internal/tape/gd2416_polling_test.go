package tape

import "testing"

func TestGD2416PollingExport(t *testing.T) {
	for _, tc := range []struct {
		body    string
		blocked bool
	}{
		{`40{"token":"opaque"}`, true},
		{"2\x1e40/ns?private_token=opaque,", true},
		{`1:220:40{"token":"opaque"}`, true},
		{`4:4a😀20:40{"token":"` + ("op" + "aque") + `"}`, true},
		{"4:2a\x1eb20:40{\"token\":\"" + ("op" + "aque") + "\"}", true},
		{`40/ns,{"message":"ordinary"}`, false},
		{`{"message":"ordinary"}`, false},
	} {
		for _, redact := range []bool{false, true} {
			out, _, err := scanBodyText(tc.body, "text/plain", "$.body", redact)
			if tc.blocked && err == nil || !tc.blocked && (err != nil || out != tc.body) {
				t.Errorf("body=%q redact=%v: out=%q err=%v", tc.body, redact, out, err)
			}
		}
	}
}
