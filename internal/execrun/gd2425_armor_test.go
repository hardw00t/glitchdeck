package execrun

import (
	"strings"
	"testing"
)

func TestGD2425AK1EvictedArmorBoundary(t *testing.T) {
	const label = "PGP PRIVATE KEY BLOCK"
	begin, end := "-----BEGIN "+label+"-----\r\n", "-----END "+label+"-----"
	payload := "Zml4dHVy" + "ZWtleWRhdGE=\r\n"
	for _, fake := range []string{"Comment: " + end, end + " suffix"} {
		for _, comment := range []string{"", strings.Repeat("x", 768)} {
			out := tail{limit: 64}
			text := begin + comment + fake + "\r\n\r\n" + strings.Repeat(payload, 100)
			for i := 0; i < len(text); i += 37 {
				out.Write([]byte(text[i:min(i+37, len(text))]))
			}
			if out.String() != "" {
				t.Error("retained payload after a non-standalone closer")
			}
			out.Write([]byte(end + "\r\n" + strings.Repeat("safe\r\n", 200)))
			if got := out.String(); !strings.HasSuffix(got, "safe") {
				t.Error("did not resume retention after a standalone matching closer")
			}
		}
	}
}
