package signing

import "testing"

func TestGD2424GraphQLEnvelopeVariables(t *testing.T) {
	secret := "test" + "-credential"
	cases := []struct {
		name, body string
		want       bool
	}{
		{"variables after query", `{"query":"mutation($x:String!){login(password:$x)}","variables":{"x":"` + secret + `"}}`, true},
		{"variables before query", `{"variables":{"x":"` + secret + `"},"query":"mutation($x:String!){login(password:$x)}"}`, true},
		{"fragment reference", `{"variables":{"x":"` + secret + `"},"query":"mutation($x:String!){...Login} fragment Login on Mutation {login(password:$x)}"}`, true},
		{"duplicate variable names", `{"query":"mutation($x:String!){login(password:$x)}","variables":{"x":"` + secret + `","x":null}}`, true},
		{"separate batch items", `[{"query":"mutation($x:String!){login(password:$x)}","variables":{}},{"query":"query { viewer }","variables":{"x":"` + secret + `"}}]`, false},
		{"batch credential", `[{"query":"query { viewer }"},{"variables":{"x":"` + secret + `"},"query":"mutation($x:String!){login(password:$x)}"}]`, true},
		{"ordinary argument", `{"query":"query($x:String!){search(text:$x)}","variables":{"x":"hello"}}`, false},
		{"missing variable", `{"query":"mutation($x:String!){login(password:$x)}","variables":{}}`, false},
		{"null variable", `{"query":"mutation($x:String){login(password:$x)}","variables":{"x":null}}`, false},
		{"unreachable fragment", `{"query":"query { viewer } fragment F on Query { login(password:$x) }","variables":{"x":"` + secret + `"}}`, false},
		{"incomplete document", `{"query":"query { ...Missing }"}`, true},
		{"unterminated document", `{"query":"query { viewer"}`, true},
		{"ordinary json", `{"query":"find {anything", "variables":{"x":"hello"}}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			budget := 1 << 20
			if got := GraphQLEnvelopeCredential(tc.body, &budget); got != tc.want {
				t.Errorf("GraphQLEnvelopeCredential() = %v, want %v", got, tc.want)
			}
		})
	}
}
