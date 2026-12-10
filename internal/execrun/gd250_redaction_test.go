package execrun

import "testing"

func TestGD250RedactionModePresence(t *testing.T) {
	yes, no := true, false
	for _, tc := range []struct {
		mode    string
		choice  *bool
		invalid bool
	}{
		{"", nil, false}, {"", &no, false}, {"", &yes, true},
		{"replay", nil, false}, {"replay", &no, false}, {"replay", &yes, true},
		{"record", nil, false}, {"record", &no, false}, {"record", &yes, false},
	} {
		o := Options{Mode: tc.mode, RedactSecrets: tc.choice}
		if tc.mode == "record" {
			o.TapeOut = "out.yaml"
		}
		if (o.ValidateMode() != nil) != tc.invalid {
			t.Fatalf("mode=%q choice=%v invalid=%v", tc.mode, tc.choice, tc.invalid)
		}
	}
}
