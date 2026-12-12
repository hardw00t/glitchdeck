package execrun

import (
	"slices"
	"strings"
	"testing"
)

func TestGD2427HTTPieReportOperands(t *testing.T) {
	credential := "user:" + "opaque-fixture"
	for _, program := range []string{"http", "https", `C:\tools\HTTPS.EXE`} {
		for _, flag := range []string{"--auth", "-a"} {
			forms := [][]string{{flag, credential}, {flag + "=" + credential}}
			if flag == "-a" {
				forms = append(forms, []string{flag + credential})
			}
			for _, form := range forms {
				args := append([]string{"env", program}, form...)
				args = append(args, "http://127.0.0.1/")
				original := slices.Clone(args)
				got := reportCommand(args)
				if strings.Contains(strings.Join(got, " "), credential) || got[len(got)-1] != args[len(args)-1] || !slices.Equal(args, original) {
					t.Errorf("%s %s: report operand not isolated from child argv or URL", program, flag)
				}
			}
		}
	}
}

func TestGD2427EnvironmentReportAssignments(t *testing.T) {
	secret := "opaque-" + "fixture"
	for _, prefix := range [][]string{{"env"}, {"env", "--"}, nil} {
		args := append(slices.Clone(prefix), "SSHPASS="+secret, "PGPASSWORD="+secret, "sshpass", "-e", "ssh", "127.0.0.1")
		original := slices.Clone(args)
		got := reportCommand(args)
		if strings.Contains(strings.Join(got, " "), secret) || !slices.Equal(args, original) {
			t.Error("assignment was retained or child argv was modified")
		}
	}
}

func TestGD2427CredentialTails(t *testing.T) {
	secret := "opaque-" + "fixture"
	ordinary := "SORT_KEY=ordinary\nPRIMARY_KEY=ordinary\nKEY_ID=ordinary\nPUBLIC_KEY=ordinary\nCACHE_KEY=ordinary"
	for _, line := range []string{
		"AWS_SECRET_ACCESS_KEY=" + secret,
		"export client_secret=" + secret,
		"SSHPASS=" + secret,
		"pgpassword=" + secret,
		"DB_PASS=" + secret,
		"SERVICE_PASSWD=" + secret,
		"BUILD_TOKEN=" + secret,
		"service_private_key=" + secret,
	} {
		text := line + "\n" + ordinary
		var retained tail
		_, _ = retained.Write([]byte(text))
		if got := retained.String(); got != ordinary {
			t.Errorf("retained tail failed to isolate %q", strings.SplitN(line, "=", 2)[0])
		}
		var clipped, verified bool
		screenImportedTail(&text, &clipped, &verified)
		if text != ordinary || !clipped {
			t.Errorf("imported tail failed to isolate %q", strings.SplitN(line, "=", 2)[0])
		}
	}
}

func TestGD2427GoogleOAuthReportToken(t *testing.T) {
	credential := "ya" + "29." + strings.Repeat("f_0-", 12)
	var retained tail
	_, _ = retained.Write([]byte(credential + "\n"))
	x := &Exec{StdoutTail: retained.String(), StderrTail: credential}
	e := Envelope{Exec: x}
	e.ScreenSigningOutput(nil)
	if x.StdoutTail != "" || x.StderrTail != "" {
		t.Error("Google OAuth access token survived report screening")
	}
	if unsafeReportTail("ya" + "29.short") {
		t.Error("short lookalike was treated as a token")
	}
}
