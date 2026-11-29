package tape

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

func TestGD248_T1_EmbeddedBase64Credential(t *testing.T) {
	token := "gh" + "p_" + strings.Repeat("X", 36)
	encoded := base64.StdEncoding.EncodeToString([]byte(token))
	in := Tape{Cassettes: []Cassette{{
		Request:  CassetteRequest{Method: "GET", Path: "/"},
		Response: CassetteResponse{Status: 200, Headers: map[string]string{"Content-Type": "application/json"}, Body: `{"value":"` + encoded + `"}`},
	}}}
	for _, redact := range []bool{false, true} {
		_, err := PrepareExport(in, redact)
		var blocked *ExportBlockedError
		if !errors.As(err, &blocked) || blocked.Kind != "github" {
			t.Error("export did not block the encoded credential")
		}
	}
}

func TestGD248_T3_SharedCredentialPatterns(t *testing.T) {
	for _, token := range []string{
		"np" + "m_" + strings.Repeat("Y", 36),
		"AS" + "IA" + strings.Repeat("Z", 16),
		"github_" + "pat_" + strings.Repeat("X", 36),
	} {
		in := Tape{Name: "fixture: " + token}
		if !signing.MatchesCredential(token) {
			t.Fatal("report screen missed the fixture")
		}
		if _, err := PrepareExport(in, false); err == nil {
			t.Error("export screen missed a report credential")
		}
		out, err := PrepareExport(in, true)
		if err != nil || out.Name != "fixture: REDACTED" {
			t.Error("export did not redact a report credential")
		}
	}
}
