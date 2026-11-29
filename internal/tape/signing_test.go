package tape

import (
	"fmt"
	"strings"
	"testing"
)

func TestTapeSigningSchema(t *testing.T) {
	secret := "whsec_" + "test_" + strings.Repeat("x", 20)
	apiKey := "sk_" + "test_" + strings.Repeat("x", 20)
	for _, location := range []struct{ name, template, path string }{
		{"http", "script: [{http: {path: /, signing: %s}}]\n", "script[].http.signing"},
		{"fault", "rules: [{id: duplicate, fault: {type: dup-webhook, params: {signing: %s}}}]\n", "rules[].fault.params.signing"},
		{"config change", "config_changes: [{before_seq: 1, rules: [{id: duplicate, fault: {type: dup-webhook, params: {signing: %s}}}]}]\n", "config_changes[].rules[].fault.params.signing"},
	} {
		for _, tc := range []struct{ name, object, suffix string }{
			{"defaults", "{scheme: stripe, secret_env: _STRIPE_2}", ""},
			{"fresh", "{scheme: stripe, secret_env: STRIPE_WEBHOOK_SECRET, mode: fresh}", ""},
			{"preserve", "{scheme: stripe, secret_env: STRIPE_WEBHOOK_SECRET, mode: preserve}", ""},
			{"scheme", "{scheme: other, secret_env: STRIPE_WEBHOOK_SECRET}", ".scheme"},
			{"scheme literal", "{scheme: " + apiKey + ", secret_env: STRIPE_WEBHOOK_SECRET}", ".scheme"},
			{"explicit secret", "{scheme: stripe, secret_env: STRIPE_WEBHOOK_SECRET, secret: " + secret + "}", ".secret"},
			{"secret in env name", "{scheme: stripe, secret_env: prefix_" + secret + "}", ".secret_env"},
			{"secret in key", "{scheme: stripe, secret_env: STRIPE_WEBHOOK_SECRET, " + secret + ": true}", "signing"},
			{"unknown key", "{scheme: stripe, secret_env: STRIPE_WEBHOOK_SECRET, extension: {token: " + secret + "}}", "signing"},
			{"unknown mode", "{scheme: stripe, secret_env: STRIPE_WEBHOOK_SECRET, mode: other}", ".mode"},
			{"empty mode", "{scheme: stripe, secret_env: STRIPE_WEBHOOK_SECRET, mode: ''}", ".mode"},
			{"empty env", "{scheme: stripe, secret_env: ''}", ".secret_env"},
			{"invalid env", "{scheme: stripe, secret_env: 4-BAD}", ".secret_env"},
			{"non-string env", "{scheme: stripe, secret_env: true}", ".secret_env"},
			{"null", "null", "signing"},
			{"duplicate", "{scheme: stripe, secret_env: STRIPE_WEBHOOK_SECRET, scheme: " + secret + "}", ".scheme"},
		} {
			t.Run(location.name+"/"+tc.name, func(t *testing.T) {
				_, err := Decode(strings.NewReader("version: 2\ntarget: demo\n" + fmt.Sprintf(location.template, tc.object)))
				if tc.suffix == "" {
					if err != nil {
						t.Fatalf("valid signing rejected: %v", err)
					}
					return
				}
				want := location.path
				if tc.suffix != "signing" {
					want += tc.suffix
				}
				if err == nil || !strings.Contains(err.Error(), want) || strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), apiKey) || strings.Contains(err.Error(), "4-BAD") {
					t.Fatalf("expected safe validation error for %s", want)
				}
			})
		}
	}
}

func TestTapeRejectsMisplacedSigning(t *testing.T) {
	for _, body := range []string{
		"signing: {}\n",
		"script: [{ws: {path: /, signing: {}}}]\n",
		"rules: [{id: wrong, fault: {type: rate-limit, params: {signing: {}}}}]\n",
		"rules: [{id: wrong, fault: {type: dup-webhook, signing: {}}}]\n",
		"rules: [{id: wrong, fault: {type: dup-webhook, params: {extra: {signing: {}}}}}]\n",
		"rules: [{id: one, fault: {type: dup-webhook, params: &p {signing: {scheme: stripe, secret_env: ENV}}}}, {id: two, fault: {type: rate-limit, params: {<<: *p}}}]\n",
	} {
		if _, err := Decode(strings.NewReader("version: 2\ntarget: demo\n" + body)); err == nil || !strings.Contains(err.Error(), "signing") {
			t.Errorf("misplaced signing accepted or not identified: %v", err)
		}
	}
}

func TestTapeSigningNamesInApplicationData(t *testing.T) {
	const input = `version: 3
target: demo
script: [{http: {path: /send, headers: {signing: ordinary}}}]
assertions: [{http_get: /state, json_eq: {signing: enabled}}]
cassettes: [{request: {method: GET, path: /state}, response: {status: 200, headers: {signing: ordinary}}}]
`
	doc, err := Decode(strings.NewReader(input))
	if err != nil || doc.Script[0].HTTP.Headers["signing"] != "ordinary" || doc.Assertions[0].JSONEq["signing"] != "enabled" || doc.Cassettes[0].Response.Headers["signing"] != "ordinary" {
		t.Fatal("a data key named signing must not be treated as configuration")
	}
}

func TestTapeSigningMalformedYAMLIsSafe(t *testing.T) {
	secret := "whsec_" + "test_" + strings.Repeat("y", 20)
	for _, tc := range []struct{ input, want string }{
		{"script: [{http: {path: /, !!merge signing: null}}]", "script[].http.signing"},
		{"script: [{http: {path: /, !!merge signing: {" + secret + ": true}}}]", "script[].http.signing"},
		{"script: [{http: {path: /, signing: *" + secret + "}}]", "undefined alias"},
		{"script: [{http: {path: /, signing: !<tag:yaml.org,2002:merge> {" + secret + ": true}}}]", "script[].http.signing"},
		{"rules: [{id: dup, fault: {type: dup-webhook, params: {signing: {scheme: stripe, secret_env: ENV}, !!binary c2lnbmluZw==: {scheme: stripe, secret_env: ENV, mode: preserve}}}}]", "rules[].fault.params.signing"},
		{"---\nsigning: {" + secret + ": one, " + secret + ": two}", "multiple tape documents"},
	} {
		_, err := Decode(strings.NewReader("version: 2\ntarget: demo\n" + tc.input))
		if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), secret) {
			t.Errorf("expected safe error identifying %s", tc.want)
		}
	}
}

func TestTapeRejectsSigningConnectionToken(t *testing.T) {
	const input = `version: 2
target: demo
script:
  - http:
      path: /
      headers: {connection: "keep-alive, stripe-signature"}
      signing: {scheme: stripe, secret_env: STRIPE_WEBHOOK_SECRET}
`
	if _, err := Decode(strings.NewReader(input)); err == nil || !strings.Contains(err.Error(), "script[].http.headers") {
		t.Fatal("fresh signing must reject a Connection token that strips the signature")
	}
}
