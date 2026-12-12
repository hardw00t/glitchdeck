package execrun

import (
	"strings"
	"testing"
)

func TestGD2425PartialJWKReportTail(t *testing.T) {
	value := "fixture" + "opaque"
	for _, tc := range []struct{ name, record, want string }{
		{"symmetric", `{"kty":"oct","k":"` + value + `"`, "status"},
		{"escaped member before type", `{"\u006b":"` + value + `"`, "status"},
		{"algorithm specific", `{"priv":"` + value + `","kty":"AKP"`, "status"},
		{"ordinary complete member", `{"k":"ordinary"}`, "status\n" + `{"k":"ordinary"}`},
		{"ordinary partial member", `{"label":"ordinary"`, "status\n" + `{"label":"ordinary"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			text := "status\n" + tc.record
			out := tail{limit: 256}
			out.Write([]byte(text))
			if got := out.String(); got != tc.want {
				t.Error("retained tail did not preserve only safe output")
			}
			report := Envelope{Exec: &Exec{StdoutTail: text, StdoutBytes: int64(len(text))}}
			report.ScreenSigningOutput(nil)
			if report.Exec.StdoutTail != tc.want {
				t.Error("imported report did not preserve only safe output")
			}
		})
	}
}

func TestGD2425OpenPGPPrivateArmorReport(t *testing.T) {
	const label = "PGP PRIVATE KEY BLOCK"
	begin, end := "-----BEGIN "+label+"-----\n", "-----END "+label+"-----\n"
	payload := "fixture" + "keydata\n"
	for _, text := range []string{begin + payload + end, begin + payload} {
		report := Envelope{Exec: &Exec{StdoutTail: text, StdoutBytes: int64(len(text))}}
		report.ScreenSigningOutput(nil)
		if report.Exec.StdoutTail != "" || !report.Exec.StdoutTruncated {
			t.Error("report retained armored private key output")
		}
	}
	for _, chunk := range []int{1, 37, 4096} {
		out := tail{limit: 64}
		text := begin + strings.Repeat(payload, 100) + end
		for i := 0; i < len(text); i += chunk {
			out.Write([]byte(text[i:min(i+chunk, len(text))]))
		}
		if out.String() != "" {
			t.Errorf("report retained an evicted armor fragment (chunk %d)", chunk)
		}
		out.Write([]byte(strings.Repeat("safe\n", 200)))
		if got := out.String(); got == "" || strings.Contains(got, "keydata") {
			t.Errorf("report failed to resume retention after the armor (chunk %d)", chunk)
		}
	}
}
