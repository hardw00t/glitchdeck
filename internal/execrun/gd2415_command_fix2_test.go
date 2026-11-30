package execrun

import (
	"reflect"
	"testing"
)

func TestGD2415CommandModeRedaction(t *testing.T) {
	tests := []struct{ args, want []string }{
		{[]string{"pwsh", "-CoM", "private script", "private arg"}, []string{"pwsh", "-CoM", "[redacted]", "[redacted]"}},
		{[]string{"pwsh", "-co", "private script"}, []string{"pwsh", "-co", "[redacted]"}},
		{[]string{"pwsh", "-ec", "private script"}, []string{"pwsh", "-ec", "[redacted]"}},
		{[]string{"pwsh", "-encodedcomm", "private script"}, []string{"pwsh", "-encodedcomm", "[redacted]"}},
		{[]string{"pwsh", "--CommandWith", "private script"}, []string{"pwsh", "--CommandWith", "[redacted]"}},
		{[]string{"pwsh", "-configurationname", "ordinary"}, []string{"pwsh", "-configurationname", "ordinary"}},
		{[]string{"powershell.exe", "/CommandWithArgs", "private script", "private arg"}, []string{"powershell.exe", "/CommandWithArgs", "[redacted]", "[redacted]"}},
		{[]string{"pwsh", "-cwa", "private script"}, []string{"pwsh", "-cwa", "[redacted]"}},
		{[]string{"powershell", "/Enc", "private script"}, []string{"powershell", "/Enc", "[redacted]"}},
		{[]string{"pwsh", "-File", "script.ps1", "-command", "argument"}, []string{"pwsh", "-File", "script.ps1", "-command", "argument"}},
		{[]string{"pwsh", "-WorkingDirectory", "-fi", "-Command", "private script"}, []string{"pwsh", "-WorkingDirectory", "-fi", "-Command", "[redacted]"}},
		{[]string{"pwsh", "-wo", "-file", "-Command", "private script"}, []string{"pwsh", "-wo", "-file", "-Command", "[redacted]"}},
		{[]string{"cmd.exe", "/S", "/Q", "/D", "/V:ON", "/Cecho private", "private arg"}, []string{"cmd.exe", "/S", "/Q", "/D", "/V:ON", "[redacted]", "[redacted]"}},
		{[]string{"cmd", "/Kecho private"}, []string{"cmd", "[redacted]"}},
		{[]string{"cmd", "/K", "private script", "private arg"}, []string{"cmd", "/K", "[redacted]", "[redacted]"}},
		{[]string{"cmd", "/S", "/Q", "/D", "/V:ON"}, []string{"cmd", "/S", "/Q", "/D", "/V:ON"}},
	}
	for _, tt := range tests {
		original := append([]string(nil), tt.args...)
		if got := reportCommand(tt.args); !reflect.DeepEqual(got, tt.want) || !reflect.DeepEqual(tt.args, original) {
			t.Errorf("reportCommand(%q) = %q, original now %q; want %q", original, got, tt.args, tt.want)
		}
	}
}

func TestGD2415CurlExpandedProxyRedaction(t *testing.T) {
	tests := []struct{ args, want []string }{
		{[]string{"curl", "--expand-proxy", "{{proxy}}", "https://127.0.0.1/"}, []string{"curl", "--expand-proxy", "[redacted]", "https://127.0.0.1/"}},
		{[]string{"curl", "--expand-x", "{{proxy}}"}, []string{"curl", "--expand-x", "[redacted]"}},
		{[]string{"curl", "--expand-preproxy", "user:private{{proxy}}"}, []string{"curl", "--expand-preproxy", "[redacted]"}},
		{[]string{"curl", "--expand-proxy=http://user:pass@127.0.0.1"}, []string{"curl", "[redacted]"}},
		{[]string{"curl", "--expand-x=127.0.0.1:8080"}, []string{"curl", "--expand-x=127.0.0.1:8080"}},
		{[]string{"curl", "--expand-x={{proxy}}"}, []string{"curl", "[redacted]"}},
		{[]string{"curl", "--expand-proxy", "user:pass@127.0.0.1"}, []string{"curl", "--expand-proxy", "[redacted]"}},
		{[]string{"curl", "--expand-proxy", "127.0.0.1:8080", "--output", "result.txt"}, []string{"curl", "--expand-proxy", "127.0.0.1:8080", "--output", "result.txt"}},
		{[]string{"curl", "--output", "{{filename}}"}, []string{"curl", "--output", "{{filename}}"}},
	}
	for _, tt := range tests {
		original := append([]string(nil), tt.args...)
		if got := reportCommand(tt.args); !reflect.DeepEqual(got, tt.want) || !reflect.DeepEqual(tt.args, original) {
			t.Errorf("reportCommand(%q) = %q, original now %q; want %q", original, got, tt.args, tt.want)
		}
	}
}
