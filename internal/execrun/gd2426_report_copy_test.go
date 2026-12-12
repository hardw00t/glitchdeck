package execrun

import (
	"slices"
	"strings"
	"testing"
)

func TestGD2426ReportAssignmentBoundaries(t *testing.T) {
	secret := "opaque " + "fixture"
	long := strings.Repeat("x", 1100)
	for _, tc := range []struct{ name, text, want string }{
		{"declare", `declare -x password="` + long + secret + "\"\nstatus=ok", "status=ok"},
		{"typeset", `typeset -gx password='` + secret + "'\nstatus=ok", "status=ok"},
		{"export", `export -p -- password=` + secret + "\nstatus=ok", "status=ok"},
		{"local", `local password=` + secret + "\nstatus=ok", "status=ok"},
		{"readonly", `readonly +x password=` + secret + "\nstatus=ok", "status=ok"},
		{"append assignment", `declare -x password+=` + secret + "\nstatus=ok", "status=ok"},
		{"second operand", `export label="public value" password=` + secret + "\nstatus=ok", "status=ok"},
		{"comment", "export password=" + secret + " # it's set\nstatus=ok", "status=ok"},
		{"ordinary declaration", "declare -x label=fixture\nstatus=ok", "declare -x label=fixture\nstatus=ok"},
		{"BOM", "\ufeffpassword=" + long + secret + "\nstatus=ok", "status=ok"},
		{"BOM indent", "\ufeff  password=" + secret + "\nstatus=ok", "status=ok"},
		{"escaped quote and evicted opening line", `password="first\"` + long + "\n" + secret + "\nclosing\"\nstatus=ok", "status=ok"},
		{"adjacent quotes", `password="first"'second` + "\n" + secret + "'\nstatus=ok", "status=ok"},
		{"nested shell quoting", `export password="$(printf '%s' "first` + "\n" + secret + "\")\"\nstatus=ok", ""},
		{"single quotes and CRLF", "password='first\\\r\n" + secret + "'\r\nstatus=ok", "status=ok"},
		{"escaped CRLF", "password=first\\\r\n" + secret + "\r\nstatus=ok", "status=ok"},
		{"unterminated", "password=\"first\n" + secret, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := Envelope{Exec: &Exec{StdoutTail: tc.text, StderrTail: tc.text}}
			e.ScreenSigningOutput(nil)
			if e.Exec.StdoutTail != tc.want || e.Exec.StderrTail != tc.want {
				t.Error("imported report did not preserve only public output")
			}
			limit := 128
			if len(tc.text) > 1000 {
				limit = 48
			}
			for _, chunk := range []int{1, len(tc.text)} {
				out := tail{limit: limit}
				for i := 0; i < len(tc.text); i += chunk {
					_, _ = out.Write([]byte(tc.text[i:min(i+chunk, len(tc.text))]))
				}
				if out.String() != tc.want {
					t.Errorf("retained report did not preserve only public output (chunk %d)", chunk)
				}
				if !strings.Contains(out.render(false), secret) && strings.Contains(tc.text, secret) {
					t.Errorf("legacy rendering changed (chunk %d)", chunk)
				}
			}
		})
	}
}

func TestGD2426SSHPassChildReportCopy(t *testing.T) {
	secret := "opaque " + "fixture"
	for _, tc := range []struct {
		args []string
		hide []int
	}{
		{[]string{"sshpass", "-e", "redis-cli", "-a", secret}, []int{4}},
		{[]string{"sshpass", "-p", secret, "--", "redis-cli", "AUTH", secret}, []int{2, 6}},
		{[]string{"sshpass", "-vP", "prompt", "-f", "fixture.txt", "env", "nice", "curl", "-d", secret, "http://127.0.0.1"}, []int{9}},
		{[]string{"sshpass", "-eP", "prompt", "redis-cli", "-a", secret}, []int{1, 2, 3, 4, 5}},
		{[]string{"sshpass", "-e", "ssh", "-p", "2222", "127.0.0.1"}, nil},
	} {
		want, orig := slices.Clone(tc.args), slices.Clone(tc.args)
		for _, i := range tc.hide {
			want[i] = "[redacted]"
		}
		if !slices.Equal(RedactCommand(tc.args), want) || !slices.Equal(tc.args, orig) {
			t.Errorf("wrong report copy for %s or original argv changed", tc.args[1])
		}
	}
}
