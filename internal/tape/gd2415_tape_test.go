package tape

import (
	"strings"
	"testing"
)

func TestGD2415NestedJSONString(t *testing.T) {
	for _, redact := range []bool{false, true} {
		_, _, err := scanBodyText(`{"payload":"{\"access_token\":\"ordinary\"}"}`, "application/json", "$.body", redact)
		if err == nil {
			t.Fatalf("redact=%v: accepted embedded credential object", redact)
		}
	}
}

func TestGD2415AssertionCredentialNames(t *testing.T) {
	for _, eq := range []map[string]any{{"auth.access_token": "ordinary"}, {"auth": map[string]any{"access_token": "ordinary"}}} {
		for _, redact := range []bool{false, true} {
			if _, err := PrepareExport(Tape{Assertions: []Assertion{{JSONEq: eq}}}, redact); err == nil {
				t.Fatalf("redact=%v: accepted credential assertion", redact)
			}
		}
	}
	ordinary := Tape{Assertions: []Assertion{{JSONEq: map[string]any{"result": map[string]any{"status.code": 200}}}}}
	if _, err := PrepareExport(ordinary, false); err != nil {
		t.Fatalf("literal nested property rejected: %v", err)
	}
}

func TestGD2415MultipartHeaders(t *testing.T) {
	for _, header := range []string{"Location: /?access_token=ordinary", "Content-Location: /?access_token=ordinary", "Authorization: ordinary"} {
		body := "--boundary\r\n" + header + "\r\n\r\nsafe\r\n--boundary--\r\n"
		for _, redact := range []bool{false, true} {
			out, _, err := scanBodyText(body, "multipart/related; boundary=boundary", "$.body", redact)
			if !redact && err == nil {
				t.Errorf("accepted %s", header)
			}
			if redact && (err != nil || strings.Contains(out, "ordinary") || !strings.Contains(out, "REDACTED")) {
				t.Errorf("failed safe rewrite of %s: %v", header, err)
			}
		}
	}
	body := "--boundary\r\nLocation: http://user:opaque@127.0.0.1/?access_token=ordinary\r\n\r\nsafe\r\n--boundary--\r\n"
	if _, _, err := scanBodyText(body, "multipart/related; boundary=boundary", "$.body", true); err == nil {
		t.Error("unsafe redirect rewrite accepted")
	}
}

func TestGD2415PlainTextJSONLines(t *testing.T) {
	for _, redact := range []bool{false, true} {
		_, _, err := scanBodyText("status\n{\"access_token\":\"ordinary\"}\nend", "text/plain", "$.body", redact)
		if err == nil {
			t.Fatalf("redact=%v: accepted JSON line", redact)
		}
	}
}

func TestGD2415SSEMetadataJSON(t *testing.T) {
	for _, name := range []string{"id", "event"} {
		for _, redact := range []bool{false, true} {
			_, _, err := scanBodyText(name+": {\"access_token\":\"ordinary\"}\n\n", "text/event-stream", "$.body", redact)
			if err == nil {
				t.Fatalf("%s redact=%v: accepted credential", name, redact)
			}
		}
	}
}
