package tape

import (
	"strings"
	"testing"
)

func TestSigningRejectsShadowedFaultParams(t *testing.T) {
	for _, params := range []string{"null", "false", "[]", "{}", "{count: 2}"} {
		input := `version: 2
rules:
  - id: source
    fault: &fault
      type: dup-webhook
      params: {signing: {scheme: stripe, secret_env: ENV}}
  - id: shadowed
    fault:
      <<: *fault
      params: ` + params
		if _, err := Decode(strings.NewReader(input)); err == nil || !strings.Contains(err.Error(), "fault.params") {
			t.Errorf("accepted shadowed signing or did not name fault.params (%s)", params)
		}
	}
	for _, params := range []string{"null", "false", "[]"} {
		input := "version: 2\nrules: [{id: dup, fault: {type: dup-webhook, params: " + params + "}}]"
		if _, err := Decode(strings.NewReader(input)); err == nil || !strings.Contains(err.Error(), "fault.params") {
			t.Errorf("expected a path-only mapping error (%s)", params)
		}
	}
	for _, body := range []string{
		"script: [{http: &signed {path: /, signing: {scheme: stripe, secret_env: ENV}}}, {<<: {http: *signed}, http: null}]",
		"script: [{http: &signed {path: /, signing: {scheme: stripe, secret_env: ENV}}}, {http: {<<: *signed, signing: {scheme: stripe, secret_env: OTHER}}}]",
	} {
		if _, err := Decode(strings.NewReader("version: 2\n" + body)); err == nil || !strings.Contains(err.Error(), "script[].http.signing") {
			t.Error("accepted a shadowed scripted signing block")
		}
	}
	const inherited = `version: 2
rules:
  - id: source
    fault: &fault
      type: dup-webhook
      params: {signing: {scheme: stripe, secret_env: ENV}}
  - id: inherited
    fault: {<<: *fault}
`
	doc, err := Decode(strings.NewReader(inherited))
	if err != nil || len(doc.Rules) != 2 || doc.Rules[1].Fault.Params["signing"] == nil {
		t.Fatal("an unshadowed merge should retain its signing configuration")
	}
}

func TestSigningRequiresTapeVersionTwo(t *testing.T) {
	for _, body := range []string{
		"script: [{http: {path: /, signing: {scheme: stripe, secret_env: ENV}}}]",
		"rules: [{id: dup, fault: {type: dup-webhook, params: {signing: {scheme: stripe, secret_env: ENV}}}}]",
		"config_changes: [{before_seq: 1, rules: [{id: dup, fault: {type: dup-webhook, params: {signing: {scheme: stripe, secret_env: ENV}}}}]}]",
	} {
		if _, err := Decode(strings.NewReader("version: 1\n" + body)); err == nil || !strings.Contains(err.Error(), "signing") || !strings.Contains(err.Error(), "version: 2") || strings.Contains(err.Error(), "ENV") {
			t.Error("version 1 signing did not produce a safe validation error")
		}
	}
}
