package tape

import (
	"bytes"
	"compress/gzip"
	"net/url"
	"strconv"
	"testing"
)

func TestGD2416PollingExportContext(t *testing.T) {
	token := "opa" + "que"
	secret := `40{"token":"` + token + `"}`
	ordinary := `40{"message":"ordinary"}`
	for _, tc := range []struct {
		name, method, path, target, media, body string
		blocked                                 bool
	}{
		{"form credential", "POST", "/socket.io/?transport=polling", "", "application/x-www-form-urlencoded", "d=" + url.QueryEscape(secret), true},
		{"form namespace", "POST", "/socket.io/?j=12", "", "application/x-www-form-urlencoded", "d=" + url.QueryEscape("40/ns?private_token="+token+","), true},
		{"JSONP restores newline before framing", "POST", "/socket.io/?j=12", "", "application/x-www-form-urlencoded", "d=" + url.QueryEscape(`4:4a\nb`+strconv.Itoa(len(secret))+":"+secret), true},
		{"form ordinary", "POST", "/socket.io/?transport=polling", "", "application/x-www-form-urlencoded", "d=" + url.QueryEscape(ordinary), false},
		{"untyped form credential", "POST", "/socket.io/?transport=polling", "", "", "d=" + url.QueryEscape(secret), true},
		{"untyped form ordinary", "POST", "/socket.io/?transport=polling", "", "", "d=" + url.QueryEscape(ordinary), false},
		{"custom form credential", "POST", "/socket.io/?transport=polling", "", "text/custom", "d=" + url.QueryEscape(secret), true},
		{"custom credential", "POST", "/socket.io/?transport=polling", "", "text/custom", secret, true},
		{"custom ordinary", "POST", "/socket.io/?transport=polling", "", "text/custom", ordinary, false},
		{"ordinary declared JSON", "POST", "/socket.io/?transport=polling", "", "application/json", `{"note":"a&d=5%"}`, false},
		{"url overrides path", "POST", "/other", "http://127.0.0.1/socket.io/?j=12", "text/custom", secret, true},
		{"path overridden", "POST", "/socket.io/?j=12", "http://127.0.0.1/other", "text/custom", secret, false},
		{"get not polling", "GET", "/socket.io/?transport=polling", "", "text/custom", secret, false},
		{"nonpolling form", "POST", "/other", "", "application/x-www-form-urlencoded", "d=" + url.QueryEscape(secret), false},
		{"generic plain scan", "POST", "/other", "", "text/plain", secret, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, redact := range []bool{false, true} {
				input := Tape{Script: []Step{{HTTP: &HTTP{Method: tc.method, Path: tc.path, URL: tc.target, Headers: map[string]string{"Content-Type": tc.media}, Body: tc.body}}}}
				if tc.media == "" {
					delete(input.Script[0].HTTP.Headers, "Content-Type")
				}
				out, err := PrepareExport(input, redact)
				if (err != nil) != tc.blocked {
					t.Fatalf("redact=%v: blocked=%v, err=%v", redact, tc.blocked, err)
				}
				if err == nil && out.Script[0].HTTP.Body != tc.body {
					t.Fatal("ordinary body changed")
				}
			}
		})
	}
}

func TestGD2416PollingStreamRequestExport(t *testing.T) {
	body := `40{"token":"` + ("opa" + "que") + `"}`
	input := Tape{Script: []Step{{Stream: &Stream{
		Method: "POST", Path: "/socket.io/?transport=polling",
		Headers: map[string]string{"Content-Type": "text/custom"}, Body: body,
	}}}}
	if _, err := PrepareExport(input, false); err == nil {
		t.Fatal("export accepted a credential-bearing polling stream request")
	}
}

func TestGD2416PollingCompressedExport(t *testing.T) {
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	_, _ = z.Write([]byte(`40{"token":"` + ("opa" + "que") + `"}`))
	_ = z.Close()
	input := Tape{Script: []Step{{HTTP: &HTTP{Method: "POST", Path: "/socket.io/?transport=polling", Headers: map[string]string{"Content-Type": "text/custom", "Content-Encoding": "gzip"}, Body: buf.String()}}}}
	for _, redact := range []bool{false, true} {
		if _, err := PrepareExport(input, redact); err == nil {
			t.Fatalf("redact=%v: compressed credential accepted", redact)
		}
	}
}
