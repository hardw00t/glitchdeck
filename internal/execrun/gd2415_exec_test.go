package execrun

import (
	"reflect"
	"strings"
	"testing"
)

func TestGD2415ReportCommandOperands(t *testing.T) {
	secret := "fixture-private-value"
	for _, args := range [][]string{
		{"curl", "--expand-user", secret}, {"curl", "--expand-user=" + secret},
		{"curl", "--expand-header", "Authorization: " + secret}, {"curl", "--expand-proxy-header=Authorization: " + secret},
		{"curl", "--expand-header", "{{field}}: " + secret}, {"curl", "--expand-proxy-header={{field}}: " + secret},
		{`C:\tools\PowerShell.EXE`, "-NoProfile", "-Command", secret}, {"/tools/PWSH.exe", "-c", secret},
		{"pwsh", "-EncodedCommand", secret}, {"pwsh", "-ec", secret}, {`C:\Windows\CMD.EXE`, "/C", secret}, {"cmd.exe", "/k", secret},
	} {
		original := append([]string(nil), args...)
		if got := reportCommand(args); strings.Contains(strings.Join(got, " "), secret) || !reflect.DeepEqual(args, original) {
			t.Errorf("reportCommand(%q) = %q", args, got)
		}
	}
	for _, args := range [][]string{
		{"curl", "--user-agent", "--expand-user", "http://127.0.0.1/"},
		{"pwsh", "-File", "task.ps1", "-Command", "status"},
	} {
		if got := reportCommand(args); !reflect.DeepEqual(args, got) {
			t.Errorf("ordinary args changed: %q", got)
		}
	}
}

func TestGD2415PEMEvictedBegin(t *testing.T) {
	for _, chunk := range []int{1, 37, 10000} {
		out := tail{limit: 64}
		text := "-----BEGIN " + "PRIVATE KEY-----\n" + strings.Repeat("private-data\n", 100) + "-----END " + "PRIVATE KEY-----\n"
		for i := 0; i < len(text); i += chunk {
			end := min(i+chunk, len(text))
			out.Write([]byte(text[i:end]))
		}
		if got := out.String(); got != "" {
			t.Errorf("chunk %d retained %q", chunk, got)
		}
	}
}

func TestGD2415PEMClosedBeforeTail(t *testing.T) {
	out := tail{limit: 32}
	text := "-----BEGIN " + "PRIVATE KEY-----\nprivate-data\n-----END " + "PRIVATE KEY-----\n" + strings.Repeat("safe\n", 200)
	out.Write([]byte(text))
	if got := out.String(); got == "" || strings.Contains(got, "private-data") {
		t.Errorf("tail = %q", got)
	}
}

func TestGD2415PEMBoundary(t *testing.T) {
	for _, tc := range []struct {
		text string
		want string
	}{
		{"job-complete", "complete"},
		{"-----BEGIN CERTIFICATE-----" + strings.Repeat("A", 1024) + "complete", "complete"},
		{strings.Repeat("a", 300) + "-----BEGIN " + "PRIVATE KEY-----\nsecret-data", ""},
		{"-----BEGIN " + strings.Repeat("A", 1024) + " PRIVATE KEY-----\nnot-safe", ""},
	} {
		out := tail{limit: 8}
		out.Write([]byte(tc.text))
		if got := out.String(); got != tc.want {
			t.Errorf("unexpected tail %q, want %q", got, tc.want)
		}
	}
}

func TestGD2415UnsignedTapeCredential(t *testing.T) {
	e := Envelope{Tape: "path/" + "gh" + "p_" + strings.Repeat("A", 36)}
	e.ScreenSigningOutput(nil)
	if e.Tape != "[redacted]" {
		t.Errorf("tape = %q", e.Tape)
	}
}
