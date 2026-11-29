package tape

import (
	"strings"
	"testing"
)

func TestGD248_T5_DecodedHTMLAttributes(t *testing.T) {
	secret := "sk-ant-" + strings.Repeat("Z", 32)
	body := `<div title="&#115` + secret[1:] + `"></div>`
	for _, redact := range []bool{false, true} {
		if _, _, err := scanBodyText(body, "text/html", "$.body", redact); err == nil {
			t.Fatal("decoded attribute credential accepted")
		}
	}
	if _, _, err := scanBodyText(`<script>safe</script>`, "text/html", "$.body", false); err != nil {
		t.Fatal("unsigned script rejected")
	}
}

func TestGD248_T6_VisibleXHTML(t *testing.T) {
	secret := "gh" + "p_" + strings.Repeat("Z", 32)
	for _, hidden := range []string{`<span hidden="hidden">noise</span>`, `<template>noise</template>`, `<head><title>noise</title></head>`, `<datalist><option>noise</option></datalist>`} {
		body := `<html xmlns="http://www.w3.org/1999/xhtml"><body>` + secret[:2] + hidden + secret[2:] + `</body></html>`
		for _, redact := range []bool{false, true} {
			if _, _, err := scanBodyText(body, "application/xhtml+xml", "$.body", redact); err == nil {
				t.Fatal("visible XHTML credential accepted")
			}
		}
	}
}

func TestGD248_T7_UntypedMultipartCalendar(t *testing.T) {
	secret := "sk-ant-" + strings.Repeat("Z", 32)
	body := "--bound\r\nContent-Disposition: form-data; name=entry\r\n\r\nBEGIN:VCA\r\n LENDAR\r\nSUMMARY:" + secret[:4] + "\r\n " + secret[4:] + "\r\nEND:VCALENDAR\r\n--bound--\r\n"
	for _, redact := range []bool{false, true} {
		if _, _, err := scanBodyText(body, "multipart/form-data; boundary=bound", "$.body", redact); err == nil {
			t.Fatal("untyped folded calendar credential accepted")
		}
	}
}

func TestGD248_T8_HTMLCharsetDeclarations(t *testing.T) {
	for _, body := range []string{
		`<meta charset="iso-2022-jp"><p>safe</p>`,
		`<meta http-equiv="Content-Type" content="text/html; charset=iso-2022-jp"><p>safe</p>`,
		`<meta http-equiv="Content-Type" content="` + strings.Repeat("Ⱥ", 32) + `; charset marker; charset=iso-2022-jp">`,
	} {
		if _, _, err := scanBodyText(body, "text/html", "$.body", false); err == nil {
			t.Fatal("unsupported HTML encoding accepted")
		}
		if _, _, err := scanBodyText(body, "text/html; charset=utf-8", "$.body", false); err != nil {
			t.Fatal("HTTP charset did not override meta")
		}
		if _, _, err := scanBodyText("\xef\xbb\xbf"+body, "text/html; charset=iso-2022-jp", "$.body", false); err != nil {
			t.Fatal("BOM did not override HTTP charset")
		}
	}
	if _, _, err := scanBodyText(`<meta charset="utf-16"><p>safe</p>`, "text/html", "$.body", false); err != nil {
		t.Fatal("HTML meta UTF-16 label did not resolve as UTF-8")
	}
}
