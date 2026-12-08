package execrun

import (
	"crypto/rand"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
)

func gd250Value(t *testing.T) string {
	t.Helper()
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func TestGD250TracedAssignmentsRetainedAndImported(t *testing.T) {
	value := gd250Value(t)
	text := "+ PGPASSWORD=" + value + "\n+ ordinary output\n"
	for _, limit := range []int{0, 24, 36} {
		t.Run(string(rune('a'+limit)), func(t *testing.T) {
			var x tail
			x.limit = limit
			for _, piece := range []string{text[:1], text[1:5], text[5:17], text[17:]} {
				_, _ = x.Write([]byte(piece))
			}
			got := x.String()
			if strings.Contains(got, value) || (limit == 0 && !strings.Contains(got, "+ ordinary output")) {
				t.Fatalf("unsafe retained output: %q", got)
			}
		})
	}
	got := text
	var truncated, verified bool
	screenImportedTail(&got, &truncated, &verified)
	if strings.Contains(got, value) || !strings.Contains(got, "+ ordinary output") {
		t.Fatalf("unsafe imported output: %q", got)
	}
	envelope := Envelope{Exec: &Exec{StdoutTail: text, StderrTail: text}}
	envelope.ScreenSigningOutput(nil)
	if envelope.Exec.StdoutTail != "+ ordinary output" || envelope.Exec.StderrTail != "+ ordinary output" {
		t.Fatal("imported streams exposed a traced assignment")
	}
	long := "+ PGPASSWORD=" + strings.Repeat("x", 1100) + value + "\n+ ordinary output\n"
	for _, chunk := range []int{1, len(long)} {
		x := tail{limit: 48}
		for i := 0; i < len(long); i += chunk {
			_, _ = x.Write([]byte(long[i:min(i+chunk, len(long))]))
		}
		if x.String() != "+ ordinary output" {
			t.Fatal("evicted traced assignment reached retained output")
		}
	}
}

func TestGD250TracePrefixCarriageReturn(t *testing.T) {
	value := gd250Value(t)
	text := "+\rPGPASSWORD=" + value + "\nordinary output\n"
	for _, chunk := range []int{1, len(text)} {
		for _, limit := range []int{0, 24} {
			x := tail{limit: limit}
			for i := 0; i < len(text); i += chunk {
				_, _ = x.Write([]byte(text[i:min(i+chunk, len(text))]))
			}
			if got := x.String(); strings.Contains(got, value) || !strings.Contains(got, "ordinary output") {
				t.Fatal("retained stream exposed a carriage-return assignment")
			}
		}
	}
	envelope := Envelope{Exec: &Exec{StdoutTail: text, StderrTail: text}}
	envelope.ScreenSigningOutput(nil)
	if strings.Contains(envelope.Exec.StdoutTail, value) || strings.Contains(envelope.Exec.StderrTail, value) ||
		!strings.Contains(envelope.Exec.StdoutTail, "ordinary output") {
		t.Fatal("imported stream exposed a carriage-return assignment")
	}
}

func TestGD250HTTPieDataIsNotPositionalHeader(t *testing.T) {
	value := gd250Value(t)
	for _, prefix := range [][]string{{"http"}, {"env", "nice", "https"}, {"http.exe"}} {
		args := append(slices.Clone(prefix), "http://localhost/", "--", "Authorization:"+value,
			"payload=token:value", "bad token:value", "token/value:example", "X-Token:"+value)
		got := RedactCommand(args)
		start := len(prefix) + 2
		if got[start] != "[redacted]" || got[start+1] != args[start+1] ||
			got[start+2] != args[start+2] || got[start+3] != args[start+3] || got[start+4] != "[redacted]" {
			t.Fatal("HTTPie positional data or headers were screened incorrectly")
		}
	}
	args := []string{"http", "--header", " Authorization : " + value}
	if got := RedactCommand(args); got[2] != "[redacted]" {
		t.Fatal("explicit header was not screened")
	}
}

func TestGD250HTTPiePositionalHeaders(t *testing.T) {
	value := gd250Value(t)
	for _, prefix := range [][]string{{"http"}, {"env", "nice", "https"}, {"http.exe"}} {
		args := append(slices.Clone(prefix), "http://localhost/", "--", "Authorization:"+value, "Accept:application/json", "item=value")
		original := slices.Clone(args)
		got := RedactCommand(args)
		if !slices.Equal(args, original) || got[len(prefix)+2] != "[redacted]" || !slices.Equal(got[len(prefix)+3:], args[len(prefix)+3:]) {
			t.Fatalf("bad command copy: %q", got)
		}
	}
}
