package execrun

import (
	"encoding/base64"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/tape"
)

func TestGD2419TimeoutScriptReport(t *testing.T) {
	for _, args := range [][]string{
		{"timeout", "5", "sh", "-c", "private script", "private argument"},
		{"env", "A=b", "timeout", "--signal=TERM", "5", "bash", "-cprivate script"},
		{"busybox", "timeout", "5", "sh", "-c", "private script"},
		{"timeout", "--unknown", "private script"},
	} {
		original := append([]string(nil), args...)
		got := RedactCommand(args)
		if strings.Contains(strings.Join(got, " "), "private") || !reflect.DeepEqual(args, original) {
			t.Errorf("report %q, child %q", got, args)
		}
	}
}

func TestGD2419NoProxyCredentialPublication(t *testing.T) {
	token := "gl" + "pat-" + strings.Repeat("A", 24)
	target, err := url.Parse("https://" + token)
	if err != nil {
		t.Fatal(err)
	}
	entry := token
	kept, dropped := mergeNoProxy(entry+",192.0.2.2", "", "", "127.0.0.1:1234", target)
	if kept != "192.0.2.2,127.0.0.1:1234" || len(dropped) != 1 || strings.Contains(dropped[0], token) {
		t.Errorf("kept %q, dropped %q", kept, dropped)
	}
	kept, _ = mergeNoProxy("", "", entry+",192.0.2.2", "127.0.0.1:1234", target)
	if kept != entry+",192.0.2.2,127.0.0.1:1234" {
		t.Errorf("effective bypass changed: %q", kept)
	}
	if got := reportNoProxy(kept); strings.Contains(got, token) || !strings.Contains(got, "192.0.2.2") {
		t.Errorf("displayed bypass %q", got)
	}
}

func TestGD2419ExecAssertionNamesAndDiffUseRegistry(t *testing.T) {
	const secret = "opaque fixture key"
	t.Setenv("GD2419_EXEC_ASSERTION_KEY", secret)
	name := base64.StdEncoding.EncodeToString([]byte(secret))
	var registry signing.Sensitive
	(signing.Config{SecretEnv: "GD2419_EXEC_ASSERTION_KEY"}).ObserveSecret(&registry)
	e := NewEnvelope("exec", "", "")
	e.SetResults([]tape.Result{{Name: name, Failures: []string{"ordinary mismatch"}}})
	e.ScreenSigningOutput(&registry)
	if e.Assertions[0].Name != "[redacted]" || strings.Join(e.Diff, "\n") != "[redacted]: ordinary mismatch" {
		t.Fatal("assertion name or diff was not screened")
	}
}
