package tape

import (
	"net/http"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

func TestGD247_S7_JoinedXMLText(t *testing.T) {
	secret := "local:" + strings.Repeat("Z", 24)
	t.Setenv("GD247_XML_KEY", secret)
	var sensitive signing.Sensitive
	if !(signing.Config{SecretEnv: "GD247_XML_KEY"}).Apply(http.Header{}, nil, &sensitive) {
		t.Fatal("test key unavailable")
	}
	for _, media := range []string{"application/xhtml+xml", "application/example+xml", "text/xml"} {
		body := "<root><a>" + secret[:6] + "</a><b>" + secret[6:] + "</b></root>"
		doc := (Tape{Script: []Step{{HTTP: &HTTP{Body: body, Headers: map[string]string{"Content-Type": media}}}}}).WithSigningProtection(&sensitive)
		for _, redact := range []bool{false, true} {
			if _, err := PrepareExport(doc, redact); err == nil {
				t.Fatal("joined XML signing material accepted")
			}
		}
	}
	secretPattern := "sk-ant-" + strings.Repeat("Z", 32)
	body := "<root><a>" + secretPattern[:4] + "</a><b>" + secretPattern[4:] + "</b><broken"
	for _, redact := range []bool{false, true} {
		if _, _, err := scanBodyText(body, "application/example+xml", "$.body", redact); err == nil {
			t.Fatal("malformed XML prefix credential accepted")
		}
	}
}

func TestGD247_S8_VisibleHTMLText(t *testing.T) {
	secret := "sk-ant-" + strings.Repeat("Z", 32)
	for _, hidden := range []string{`<span hidden><i>noise</i></span>`, `<template><p>noise</p></template>`, `<span hidden>noise<br>more</span>`, `<svg><g hidden/></svg><span hidden>noise</span>`, `</unmatched><span hidden>noise</span>`} {
		body := "<div>" + secret[:4] + hidden + secret[4:] + "</div>"
		for _, redact := range []bool{false, true} {
			if _, _, err := scanBodyText(body, "text/html", "$.body", redact); err == nil {
				t.Fatal("visible HTML credential accepted")
			}
		}
	}
	body := "<div>" + secret[:4] + "<svg><g hidden/><g hidden>noise</g>" + secret[4:] + "</svg></div>"
	if _, _, err := scanBodyText(body, "text/html", "$.body", false); err == nil {
		t.Fatal("visible foreign text accepted")
	}
	body = "<ul><li>" + secret[:4] + "<li hidden>noise<li>" + secret[4:] + "</ul>"
	if _, _, err := scanBodyText(body, "text/html", "$.body", false); err == nil {
		t.Fatal("visible text after implied end tag accepted")
	}
}

func TestGD247_S9_FoldedCalendarFirstLine(t *testing.T) {
	secret := "sk-ant-" + strings.Repeat("Z", 32)
	for _, ending := range []string{"\r\n", "\n"} {
		body := "BEGIN:VCA" + ending + " LENDAR" + ending + "SUMMARY:" + secret[:4] + ending + "\t" + secret[4:] + ending + "END:VCALENDAR" + ending
		for _, redact := range []bool{false, true} {
			if _, _, err := scanBodyText(body, "", "$.body", redact); err == nil {
				t.Fatal("folded implicit calendar credential accepted")
			}
		}
	}
}
