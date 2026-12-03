package tape

import (
	"encoding/json"
	"testing"
)

func TestGD2424GraphQLEnvelopeExport(t *testing.T) {
	secret := "opaque-" + "fixture"
	query := `mutation { login(password: "` + secret + `") }`
	encoded, err := json.Marshal(query)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, body string
		blocked    bool
	}{
		{"single", `{"query":` + string(encoded) + `}`, true},
		{"batch", `[{"query":"query { viewer { name } }"},{"query":` + string(encoded) + `}]`, true},
		{"escaped key", `{"\u0071uery":` + string(encoded) + `}`, true},
		{"duplicate key", `{"query":` + string(encoded) + `,"query":"ordinary"}`, true},
		{"ordinary structured search", `{"query":"search(password: example) {notes}"}`, false},
		{"variable default", `{"query":"mutation Login($v: String = \"` + secret + `\") { login(password: $v) }"}`, true},
		{"variable value", `{"variables":{"v":"` + secret + `"},"query":"mutation Login($v: String!) { login(password: $v) }"}`, true},
		{"incomplete scan", `{"query":"mutation { ...! login(password: \"` + secret + `\") }"}`, true},
		{"comment prefix", `{"query":"# request\nmutation { login(password: \"` + secret + `\") }"}`, true},
		{"ordinary query", `{"query":"search for password (example"}`, false},
		{"nested query", `{"data":{"query":` + string(encoded) + `}}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) { gd2422CheckBody(t, "application/json", tc.body, tc.blocked) })
	}
}
