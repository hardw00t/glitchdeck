package proxy

import "testing"

func TestGD2416HTTPPreviewPollingAndUntypedForms(t *testing.T) {
	for _, tc := range []struct {
		media, body string
		blocked     bool
	}{
		{"text/plain", `40{"token":"opaque"}`, true},
		{"text/plain", "2\x1e40/ns?private_token=opaque,", true},
		{"text/plain", `1:220:40{"token":"opaque"}`, true},
		{"text/plain", `40/ns,{"message":"ordinary"}`, false},
		{"application/json", `{"message":"ordinary"}`, false},
		{"", "password=opaque", true},
		{"", "user=alice&pass%77ord=" + ("op" + "aque"), true},
		{"", "user=alice\r\npassword=opaque", true},
		{"", "ordinary message", false},
	} {
		got := gd249FollowupSnippet(t, tc.media, tc.body)
		if tc.blocked && got != nil && *got != "" || !tc.blocked && (got == nil || *got != tc.body) {
			t.Errorf("media=%q body=%q: snippet=%v", tc.media, tc.body, got)
		}
	}
}

func TestGD2416PlainTextPreviewScreensIndependentJSONLines(t *testing.T) {
	secret := "opaque-" + "fixture"
	for _, body := range []string{
		"not JSON\n" + `{"password":"` + secret + `"}`,
		"status\n\ufeff" + `{"password":"` + secret + `"}`,
		`{"message":"ordinary"}` + "\r\n" + `[{"password":"` + secret + `"}]`,
	} {
		if got := gd249FollowupSnippet(t, "text/plain", body); got != nil && *got != "" {
			t.Fatal("HTTP preview retained a credential in a JSON record")
		}
	}
	body := `{"message":"ordinary"}` + "\n" + `[{"output_tokens":42}]`
	if got := gd249FollowupSnippet(t, "text/plain", body); got == nil || *got != body {
		t.Fatal("HTTP preview withheld ordinary JSON records")
	}
}
