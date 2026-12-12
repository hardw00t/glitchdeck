package tape

import "testing"

func TestGD2423StructuredAF(t *testing.T) {
	secret := "test-" + "credential"
	tests := []struct {
		name, media, body string
		blocked           bool
	}{
		{"fragment", "application/graphql", `mutation M($x: String = "` + secret + `") { ...Login } fragment Login on Mutation { login(password: $x) }`, true},
		{"nested fragment", "application/graphql", `fragment Inner on Mutation { login(password: $x) } fragment Outer on Mutation { ...Inner } mutation M($x: String = "` + secret + `") { ...Outer }`, true},
		{"separate operation", "application/graphql", `query Q($x: String = "ordinary") { search(text: $x) } mutation M($x: String!) { ...Login } fragment Login on Mutation { login(password: $x) }`, false},
		{"ordinary fragment", "application/graphql", `query Q($x: String = "ordinary") { ...F } fragment F on Query { search(text: $x) }`, false},
		{"float and inline fragment", "application/graphql", `query fragment { ... @skip(if: false) { search(weight: 1.5) } }`, false},
		{"fragment later operation", "application/graphql", `query Q($x: String!) { ...Login } mutation M($x: String = "` + secret + `") { ...Login } fragment Login on Mutation { login(password: $x) }`, true},
		{"missing fragment fails closed", "application/graphql", `query Q { ...Missing }`, true},
		{"cyclic fragments fail closed", "application/graphql", `query Q { ...A } fragment A on Query { ...B } fragment B on Query { ...A }`, true},
		{"sequence block boundary", "application/yaml", "- note: |\n    ordinary\n  password: " + secret + "\n", true},
		{"wide sequence block boundary", "application/yaml", "-   note: |\n      ordinary\n    password: " + secret + "\n", true},
		{"nested sequence block boundary", "application/yaml", "- - note: |\n      ordinary\n    password: " + secret + "\n", true},
		{"indentless sequence", "application/yaml", "password:\n- " + secret + "\n", true},
		{"tab indentless sequence", "application/yaml", "password:\n-\t" + secret + "\n", true},
		{"comment before value", "application/yaml", "password:\n# comment\n\n  - " + secret + "\n", true},
		{"nonbreaking space before hash", "application/yaml", "password:\n  \u00a0#" + secret + "\nlabel: ordinary\n", true},
		{"cr lines", "application/yaml", "note: ordinary\rpassword: " + secret + "\r", true},
		{"cr comment before mapping", "application/yaml", "# comment\rpassword: " + secret + "\r", true},
		{"crlf lines", "application/yaml", "note: ordinary\r\npassword: " + secret + "\r\n", true},
		{"ordinary yaml", "application/yaml", "- note: |\n    password: example\n  name: ordinary\n", false},
		{"ordinary block sequence", "application/yaml", "- |\n  password: example\n- ordinary\n", false},
		{"cr block boundary", "application/yaml", "- note: |\r    ordinary\r  password: " + secret + "\r", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			budget := scanBudget{remaining: 1 << 20}
			err := checkStructuredTextCredentials(tt.media, tt.body, "$.body", &budget)
			if (err != nil) != tt.blocked {
				t.Errorf("blocked = %v, want %v", err != nil, tt.blocked)
			}
		})
	}
}
