package execrun

import (
	"slices"
	"strings"
	"testing"
)

func TestGD2426RetainedCredentialAssignments(t *testing.T) {
	secret := "opaque " + "fixture"
	for _, tc := range []struct {
		name, input  string
		limit, chunk int
	}{
		{"complete", "password=" + secret + "\nPasswd: " + secret + "\nstatus=ok\n", 128, 7},
		{"with sensitive header", "Set-Cookie: " + secret + "\npassword=" + secret + "\nstatus=ok\n", 128, 7},
		{"carriage return in value", "password=prefix\r" + secret + "\nstatus=ok\n", 32, 7},
		{"limit splits name", "password=" + secret + "\nstatus=ok\n", len("word=" + secret + "\nstatus=ok\n"), 7},
		{"limit splits value", "token=" + strings.Repeat("x", 64) + secret + "\nstatus=ok\n", 32, 7},
		{"evicted value prefix", "token=" + strings.Repeat("x", 1100) + secret + "\nstatus=ok\n", 32, 7},
		{"evicted assignment in one write", "\tpassword = " + strings.Repeat("x", 1100) + secret + "\nstatus=ok\n", 32, 2048},
		{"unterminated", "status=ok\npassword=" + secret, 128, 7},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var header tailHeader
			out := tail{limit: tc.limit, evictedHeader: &header}
			for i := 0; i < len(tc.input); i += tc.chunk {
				_, _ = out.Write([]byte(tc.input[i:min(i+tc.chunk, len(tc.input))]))
			}
			if got := out.String(); got != "status=ok" {
				t.Error("retained tail did not strip only the credential assignments")
			}
			if !strings.Contains(out.render(false), secret) {
				t.Error("legacy terminal rendering was changed")
			}
		})
	}
}

func TestGD2426ImportedCredentialAssignments(t *testing.T) {
	secret := "opaque " + "fixture"
	text := "username=fixture\r\npassword=" + secret + "\r\n\tPasswd : " + secret + "\nprofile[token]=" + secret + "\nstatus=ok"
	e := Envelope{Exec: &Exec{StdoutTail: text, StderrTail: text, StdoutBytes: int64(len(text)), StderrBytes: int64(len(text))}}
	e.ScreenSigningOutput(nil)
	const want = "username=fixture\r\nstatus=ok"
	if e.Exec.StdoutTail != want || e.Exec.StderrTail != want || !e.Exec.StdoutTruncated || !e.Exec.StderrTruncated {
		t.Error("imported tails did not strip only the credential assignments")
	}
}

func TestGD2426ImportedCredentialAssignmentWithJSON(t *testing.T) {
	secret := "opaque " + "fixture"
	text := `password={"token":"fixture"}` + secret + "\nstatus=ok"
	e := Envelope{Exec: &Exec{StdoutTail: text}}
	e.ScreenSigningOutput(nil)
	if strings.Contains(e.Exec.StdoutTail, secret) {
		t.Error("JSON screening exposed the suffix of a credential assignment")
	}
}

func TestGD2426SSHPassReportCopy(t *testing.T) {
	secret := "opaque " + "fixture"
	for _, tc := range []struct {
		args     []string
		redacted int
	}{
		{[]string{"sshpass", "-p", secret, "ssh", "127.0.0.1"}, 2},
		{[]string{"/usr/bin/sshpass", "-p" + secret, "ssh", "127.0.0.1"}, 1},
		{[]string{"sshpass", "-P", "prompt", "-vp" + secret, "ssh", "127.0.0.1"}, 3},
		{[]string{"sshpass", "-e", "ssh", "-p", "2222", "127.0.0.1"}, -1},
	} {
		want, original := slices.Clone(tc.args), slices.Clone(tc.args)
		if tc.redacted >= 0 {
			want[tc.redacted] = "[redacted]"
		}
		if got := RedactCommand(tc.args); !slices.Equal(got, want) || !slices.Equal(tc.args, original) {
			t.Errorf("wrong report copy or modified argv (redaction index %d)", tc.redacted)
		}
	}
}
