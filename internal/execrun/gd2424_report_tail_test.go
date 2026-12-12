package execrun

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestGD2424RetainedJSONRestartsAfterBrokenString(t *testing.T) {
	secret := "fixture" + "-refresh-value"
	for _, newline := range []string{"\n", "\r\n"} {
		for _, limit := range []int{64, 4096} {
			prefix := `{"message":"` + strings.Repeat("x", 800)
			input := prefix + newline + `{"message":"}","refresh_token":"` + secret + `"}` + newline + "ordinary"
			var out tail
			out.limit = limit
			for i := 0; i < len(input); i += 17 {
				_, _ = out.Write([]byte(input[i:min(i+17, len(input))]))
			}
			got := out.String()
			if strings.Contains(got, secret) || !strings.HasSuffix(got, "ordinary") || !out.clipped {
				t.Errorf("newline %q, limit %d: must remove credential record and preserve ordinary output", newline, limit)
			}
		}
	}
}

func TestGD2424ImportedJSONTailsScreenBothStreams(t *testing.T) {
	secret := "fixture" + "-refresh-value"
	out := `{"refresh_token":"` + secret + `"}` + "\nordinary"
	input, err := json.Marshal(Envelope{Exec: &Exec{StdoutTail: out, StderrTail: out}})
	if err != nil {
		t.Fatal(err)
	}
	var report Envelope
	if err := json.Unmarshal(input, &report); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		report.ScreenSigningOutput(nil)
		if report.Exec.StdoutTail != "ordinary" || report.Exec.StderrTail != "ordinary" || !report.Exec.StdoutTruncated || !report.Exec.StderrTruncated {
			t.Fatal("imported tails must remove credential records, preserve ordinary output and mark truncation")
		}
	}
}
