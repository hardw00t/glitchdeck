package proxy

import (
	"encoding/json"
	"testing"
)

func TestGD2424GraphQLEnvelopePreview(t *testing.T) {
	secret := "opaque-" + "fixture"
	query, err := json.Marshal(`mutation { login(password: "` + secret + `") }`)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, body string
		safe       bool
	}{
		{"single", `{"query":` + string(query) + `}`, false},
		{"batch", `[{"query":"query { viewer { name } }"},{"query":` + string(query) + `}]`, false},
		{"escaped key", `{"\u0071uery":` + string(query) + `}`, false},
		{"variable value", `{"query":"mutation Login($v: String!) { login(password: $v) }","variables":{"v":"` + secret + `"}}`, false},
		{"incomplete scan", `{"query":"mutation { ...! login(password: \"` + secret + `\") }"}`, false},
		{"ordinary", `{"query":"search for password (example"}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := safeMediaBodyPreview(nil, tc.body, false, false, true, false); got != tc.safe {
				t.Errorf("preview safe = %t, want %t", got, tc.safe)
			}
		})
	}
}
