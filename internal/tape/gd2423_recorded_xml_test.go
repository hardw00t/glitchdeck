package tape

import "testing"

func TestGD2423RecordedXMLPasswordElement(t *testing.T) {
	secret := "opaque-" + "fixture-password"
	for _, redact := range []bool{false, true} {
		for _, message := range []string{
			`<login><Password>` + secret + `</Password></login>`,
			`<login xmlns:p="urn:example:login"><p:Password><![CDATA[` + secret + `]]></p:Password></login>`,
			`<login/></extra><entry password="` + secret + `"/>`,
			`<entry xmlns:p="xmlns" p:password="` + secret + `"/>`,
		} {
			input := Tape{Script: []Step{{WS: &WS{Path: "/ws", Messages: []string{message}}}}}
			_, err := PrepareExport(input, redact)
			gd2422ExpectCredentialBlock(t, err)
		}
		for _, message := range []string{
			`<login><Password/><note>ordinary</note></login>`,
			`<p:Password xmlns:p="` + wsSecurityNamespace + `" Type="PasswordDigest">ordinary</p:Password>`,
		} {
			input := Tape{Script: []Step{{WS: &WS{Path: "/ws", Messages: []string{message}}}}}
			out, err := PrepareExport(input, redact)
			if err != nil || out.Script[0].WS.Messages[0] != message {
				t.Errorf("ordinary XML message changed: %v", err)
			}
		}
	}
}
