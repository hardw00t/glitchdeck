package tape

import (
	"encoding/base64"
	"errors"
	"testing"
)

func TestGD2427UntypedPartialExport(t *testing.T) {
	fragment := "opaque-" + "fixture"
	for _, response := range []CassetteResponse{
		{Status: 206, Body: fragment},
		{Status: 206, Headers: map[string]string{"Content-Encoding": "identity"}, Body: fragment},
		{Status: 200, Headers: map[string]string{"Content-Range": "bytes 13-26/29"}, Body: fragment},
	} {
		for _, redact := range []bool{false, true} {
			_, err := PrepareExport(Tape{Cassettes: []Cassette{{Response: response}}}, redact)
			var blocked *ExportBlockedError
			if !errors.As(err, &blocked) || blocked.Kind != "unsupported_encoding" {
				t.Errorf("untyped partial response with status %d, redact=%t: got %v", response.Status, redact, err)
			}
		}
	}
	for _, response := range []CassetteResponse{
		{Status: 200, Body: fragment},
		{Status: 206, Headers: map[string]string{"Content-Type": "text/plain"}, Body: fragment},
	} {
		out, err := PrepareExport(Tape{Cassettes: []Cassette{{Response: response}}}, false)
		if err != nil || out.Cassettes[0].Response.Body != fragment {
			t.Errorf("ordinary response with status %d changed: %v", response.Status, err)
		}
	}
}

func TestGD2427EncodedHTTPXMLUnsupportedCharset(t *testing.T) {
	secret := "opaque-" + "fixture"
	for _, text := range []string{
		`<?xml version="1.0" encoding="ISO-8859-1"?><root><label>caf` + "\xe9" + "</label><password>" + secret + "</password></root>",
		`<?xml version="1.0" encoding="ISO-8859-1"?><root><label>ordinary</label></root>`,
		"<root><label>caf\xe9</label><password>" + secret + "</password></root>",
	} {
		body := base64.StdEncoding.EncodeToString([]byte(text))
		for _, redact := range []bool{false, true} {
			_, err := PrepareExport(Tape{Script: []Step{{HTTP: &HTTP{Body: body}}}}, redact)
			var blocked *ExportBlockedError
			if !errors.As(err, &blocked) || blocked.Kind != "unsupported_encoding" {
				t.Errorf("expected unsupported encoding for decoded XML with redact=%t, got %v", redact, err)
			}
		}
	}
}
