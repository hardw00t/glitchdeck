package signing

import (
	"strings"
	"testing"
)

func TestGD2419FormURLRelativeReferences(t *testing.T) {
	marker := "form-" + "fixture"
	for _, tc := range []struct {
		value string
		want  bool
	}{
		{"callback?code=" + marker, true},
		{"auth/callback?token=" + marker, true},
		{"?token=" + marker, true},
		{"#access_token=" + marker, true},
		{"40/callback?token=" + marker + ",some,more,", true},
		{"#callback?code=" + marker, true},
		{"callback;jsessionid=" + marker, true},
		{"40/callback?token=" + marker, true},
		{"callback?state=ordinary", false},
		{"40/namespace?token=" + marker + "&return=http://192.0.2.1,", false},
		{"a note?token=" + marker, false},
		{"callback?token=%invalid", false},
		{"40/namespace?token=" + marker + ",", false},
		{"42/namespace?token=" + marker + ",[1]", false},
		{"/" + strings.Repeat("a", 8<<10) + "?view=ordinary", true},
		{"callback?view=" + strings.Repeat("a", 8<<10), true},
	} {
		if got := FormURLHasCredential(tc.value); got != tc.want {
			t.Errorf("FormURLHasCredential(%q) = %v, want %v", tc.value[:min(len(tc.value), 80)], got, tc.want)
		}
	}
}
