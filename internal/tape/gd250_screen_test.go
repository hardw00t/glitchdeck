package tape

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"testing"
)

func gd250Secret() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}
func TestGD250Publication(t *testing.T) {
	s := gd250Secret()
	multipart := func(filename, body string) string {
		return "--bound\r\nContent-Disposition: form-data; name=\"file\"; filename=\"" + filename + "\"\r\n\r\n" + body + "\r\n--bound--\r\n"
	}
	cases := []struct {
		name, media, body string
		headers           map[string]string
	}{
		{"range", "application/x-www-form-urlencoded", s, map[string]string{"Content-Range": "bytes 4-35/100"}},
		{"form-token", "application/x-www-form-urlencoded", "ordinary=1&x%5BJoB_ToKeN%5D=" + s, nil},
		{"form-webhook", "application/x-www-form-urlencoded", "next=https%3A%2F%2Fhooks.slack.com%2Fservices%2FT123%2FB456%2F" + s, nil},
		{"csv", "multipart/form-data; boundary=bound", multipart("data.CSV", "password,other\r\n"+s+",ok\r\n"), nil},
		{"multipart-header", "multipart/mixed; boundary=bound", "--bound\r\nAeG-SaS-KeY: " + s + "\r\n\r\nordinary\r\n--bound--\r\n", nil},
		{"file-env", "multipart/form-data; boundary=bound", multipart("data.env", "PGPASSWORD="+s+"\r\n"), nil},
		{"csv-env", "multipart/form-data; boundary=bound", multipart("data.csv", "PGPASSWORD="+s+"\r\n"), nil},
		{"env", "text/plain", "\ufeffPGPASSWORD=" + s + "\r\n", nil},
		{"har", "application/json", fmt.Sprintf(`[{"value":%q,"name":"aeg-sas-key"}]`, s), nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			for _, redact := range []bool{false, true} {
				h := map[string]string{"Content-Type": tc.media}
				for k, v := range tc.headers {
					h[k] = v
				}
				out, err := PrepareExport(Tape{Script: []Step{{HTTP: &HTTP{Headers: h, Body: tc.body}}}}, redact)
				if err == nil {
					var b bytes.Buffer
					if err = Encode(&b, out); err != nil {
						t.Fatal(err)
					}
					if strings.Contains(b.String(), s) {
						t.Errorf("published secret redact=%v", redact)
					}
					if tc.name == "range" {
						t.Errorf("partial form published redact=%v", redact)
					}
				}
			}
		})
	}
	for _, redact := range []bool{false, true} {
		doc := Tape{Script: []Step{{HTTP: &HTTP{Headers: map[string]string{"AeG-SaS-KeY": s, "X-Unrelated-Key": "visible"}}}}}
		out, err := PrepareExport(doc, redact)
		if !redact && err == nil {
			t.Error("sensitive header accepted in block mode")
		}
		if redact && (err != nil || strings.Contains(out.Script[0].HTTP.Headers["AeG-SaS-KeY"], s) || out.Script[0].HTTP.Headers["X-Unrelated-Key"] != "visible") {
			t.Errorf("header rewrite failed: %v", err)
		}
	}
	for _, redact := range []bool{false, true} {
		_, err := PrepareExport(Tape{Assertions: []Assertion{{JSONEq: map[string]any{"headers": []any{map[string]any{"name": "aeg-sas-key", "value": s}}}}}}, redact)
		if err == nil {
			t.Error("assertion published header value")
		}
	}
	for _, truncated := range []bool{false, true} {
		doc := Tape{Version: 3, Incomplete: !truncated, Truncated: truncated, IncompleteReason: s + "\ninjected"}
		if err := validate(doc); err == nil || err.Error() != "incomplete tape" {
			t.Errorf("unsafe diagnostic: %v", err)
		}
	}
}
func TestGD250ConfiguredURLPublication(t *testing.T) {
	marker := gd250Secret()
	for _, value := range []string{
		"https://hooks.slack.com./services/T123/B456/" + marker,
		"/services/T123/B456/" + marker,
		"/items?next=" + url.QueryEscape("https://hooks.slack.com/services/T123/B456/"+marker),
	} {
		for _, doc := range []Tape{
			{Target: value},
			{Script: []Step{{HTTP: &HTTP{Path: value}}}},
		} {
			if _, err := PrepareExport(doc, false); err == nil {
				t.Error("credential URL accepted without redaction")
			}
			out, err := PrepareExport(doc, true)
			if err != nil {
				t.Errorf("credential URL could not be redacted: %v", err)
				continue
			}
			var b bytes.Buffer
			if err := Encode(&b, out); err != nil {
				t.Fatal(err)
			}
			if strings.Contains(b.String(), marker) {
				t.Error("credential URL published")
			}
		}
	}
	for _, redact := range []bool{false, true} {
		doc := Tape{Target: "${DEMO_TLS}", Script: []Step{{HTTP: &HTTP{Path: "/items?limit=3"}}}}
		out, err := PrepareExport(doc, redact)
		if err != nil || out.Target != doc.Target || out.Script[0].HTTP.Path != doc.Script[0].HTTP.Path {
			t.Errorf("ordinary configured target changed: %v", err)
		}
	}
}
func TestGD250RangesAndBoundaries(t *testing.T) {
	secret := gd250Secret()
	part := "--inner\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n" + secret + "\r\n--inner--\r\n"
	cases := []CassetteResponse{
		{Status: 206, Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, Body: secret},
		{Status: 200, Headers: map[string]string{"Content-Type": "multipart/byteranges; boundary=inner"}, Body: part},
		{Status: 200, Headers: map[string]string{"Content-Type": "multipart/mixed; boundary=outer"}, Body: "--outer\r\nContent-Type: multipart/byteranges; boundary=inner\r\n\r\n" + part + "\r\n--outer--\r\n"},
	}
	for _, response := range cases {
		for _, redact := range []bool{false, true} {
			_, err := PrepareExport(Tape{Cassettes: []Cassette{{Response: response}}}, redact)
			if err == nil {
				t.Error("partial form was published")
			}
		}
	}
	for _, boundary := range []string{"", strings.Repeat("a", 70), strings.Repeat("a", 71), strings.Repeat("a", 4096)} {
		body := "--" + boundary + "\r\nContent-Type: text/plain\r\n\r\nhello\r\n--" + boundary + "--\r\n"
		b := scanBudget{remaining: 64 << 20}
		out := body
		err := scanExportMultipart(body, "multipart/mixed", boundary, "$", &out, false, 0, &b)
		if (err == nil) != (len(boundary) == 70) {
			t.Errorf("boundary length %d: %v", len(boundary), err)
		}
	}
	longBoundary := strings.Repeat("x", 71)
	nested := "--outer\r\nContent-Type: multipart/mixed; boundary=" + longBoundary + "\r\n\r\n--" + longBoundary + "\r\n\r\n" + secret + "\r\n--" + longBoundary + "--\r\n\r\n--outer--\r\n"
	for _, redact := range []bool{false, true} {
		doc := Tape{Script: []Step{{HTTP: &HTTP{Headers: map[string]string{"Content-Type": "multipart/mixed; boundary=outer"}, Body: nested}}}}
		out, err := PrepareExport(doc, redact)
		if err == nil && strings.Contains(out.Script[0].HTTP.Body, secret) {
			t.Error("invalid nested multipart published")
		}
	}
	form := Tape{Script: []Step{{HTTP: &HTTP{Headers: map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, Body: "name=ordinary"}}}}
	if out, err := PrepareExport(form, false); err != nil || out.Script[0].HTTP.Body != "name=ordinary" {
		t.Errorf("complete form changed: %v", err)
	}
	clean := "--bound\r\nContent-Disposition: form-data; name=\"file\"; filename=\"data.csv\"\r\n\r\nname,count\r\nitem,3\r\n\r\n--bound--\r\n"
	doc := Tape{Script: []Step{{HTTP: &HTTP{Headers: map[string]string{"Content-Type": "multipart/form-data; boundary=bound"}, Body: clean}}}}
	out, err := PrepareExport(doc, true)
	if err != nil || out.Script[0].HTTP.Body != clean {
		t.Errorf("clean CSV changed: %v", err)
	}
}
func FuzzGD250MultipartBoundaryRange(f *testing.F) {
	f.Add("bound", false)
	f.Add(strings.Repeat("x", 71), true)
	f.Fuzz(func(t *testing.T, boundary string, partial bool) {
		if len(boundary) > 512 || strings.ContainsAny(boundary, "\r\n\"") {
			t.Skip()
		}
		body := "--" + boundary + "\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nordinary=value\r\n--" + boundary + "--\r\n"
		b := scanBudget{remaining: 64 << 20, partialBody: partial}
		out := body
		err := scanExportMultipart(body, "multipart/mixed", boundary, "$.body", &out, false, 0, &b)
		if (len(boundary) == 0 || len(boundary) > 70 || partial) && err == nil {
			t.Fatal("invalid or partial multipart accepted")
		}
	})
}
