package execrun

import (
	"slices"
	"testing"
)

func TestGD2427HTTPieShortAuthClusters(t *testing.T) {
	credential := "fixture-user:" + "opaque-fixture"
	const target = "http://127.0.0.1/"
	for _, tc := range []struct {
		name string
		args []string
		want []string
	}{
		{"separate", []string{"http", "-va", credential, target}, []string{"http", "-va", "[redacted]", target}},
		{"attached", []string{"https", "-vva" + credential, target}, []string{"https", "[redacted]", target}},
		{"auth-first", []string{"http", "-av" + credential, target}, []string{"http", "[redacted]", target}},
		{"print-operand", []string{"http", "-vpa", target}, []string{"http", "-vpa", target}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			original := slices.Clone(tc.args)
			if got := RedactCommand(tc.args); !slices.Equal(got, tc.want) || !slices.Equal(tc.args, original) {
				t.Fatal("incorrect HTTPie report redaction or modified child argv")
			}
		})
	}
}

func TestGD2427SSHPassSelectedEnvironment(t *testing.T) {
	secret := "opaque-" + "fixture"
	for _, name := range []string{"LOGIN_DATA", "SSHPASS", "passdata"} {
		flag := "-e" + name
		if name == "SSHPASS" {
			flag = "-e"
		}
		t.Run(name, func(t *testing.T) {
			args := []string{"env", "--", name + "=" + secret, "OTHER=ordinary", "nice", "sshpass", flag, "ssh", "127.0.0.1"}
			original := slices.Clone(args)
			want := slices.Clone(args)
			want[2] = "[redacted]"
			if name == "passdata" {
				// The legacy interpretation of -ep also requires withholding the suffix.
				for i := 6; i < len(want); i++ {
					want[i] = "[redacted]"
				}
			}
			if got := RedactCommand(args); !slices.Equal(got, want) || !slices.Equal(args, original) {
				t.Fatal("incorrect sshpass report redaction or modified child argv")
			}
		})
	}
}

func TestGD2427AzureStorageKeyTails(t *testing.T) {
	secret := "opaque-" + "fixture"
	const ordinary = "SORT_KEY=ordinary\nPRIMARY_KEY=ordinary\nPUBLIC_KEY=ordinary\nCACHE_KEY=ordinary\nKEY_ID=ordinary"
	text := "AZURE_STORAGE_KEY=" + secret + "\n" + ordinary
	t.Run("captured", func(t *testing.T) {
		var retained tail
		_, _ = retained.Write([]byte(text))
		if retained.String() != ordinary {
			t.Fatal("captured tail did not isolate Azure storage key")
		}
	})
	t.Run("imported", func(t *testing.T) {
		imported := text
		var clipped, verified bool
		screenImportedTail(&imported, &clipped, &verified)
		if imported != ordinary || !clipped {
			t.Fatal("imported tail did not isolate Azure storage key")
		}
	})
}
