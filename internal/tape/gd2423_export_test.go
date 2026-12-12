package tape

import (
	"errors"
	"strings"
	"testing"
)

func TestGD2423CredentialBodyExport(t *testing.T) {
	secret := strings.Join([]string{"opaque", "password"}, "-")
	for _, tc := range []struct {
		name, media, body string
		blocked           bool
	}{
		{"soap login", "text/xml", `<login xmlns="urn:partner.soap.sforce.com"><username>fixture</username><password>` + secret + `</password></login>`, true},
		{"XML shared name", "application/xml", `<a><accessToken><![CDATA[` + secret + `]]></accessToken></a>`, true},
		{"ordinary XML", "application/xml", `<entry><password/><label>ordinary</label></entry>`, false},
		{"GraphQL argument", "application/graphql", `mutation { login(password: "` + secret + `") }`, true},
		{"GraphQL object", "application/graphql", "mutation { login(input: { password # comment\n : \"\"\"" + secret + "\"\"\" }) }", true},
		{"GraphQL ordinary", "application/graphql", `query { search(text: "password: example") { name } }`, false},
		{"GraphQL credential variable default", "application/graphql", `mutation Login($input: String = "` + secret + `") { login(password: $input) }`, true},
		{"GraphQL ordinary variable default", "application/graphql", `query Search($input: String = "ordinary") { search(text: $input) { name } }`, false},
		{"GraphQL separate operations", "application/graphql", `query Search($input: String = "ordinary") { search(text: $input) { name } } mutation Login($input: String!) { login(password: $input) }`, false},
		{"GraphQL variable", "application/graphql", `mutation Login($password: String!) { login(password: $password) }`, false},
		{"YAML nested", "application/yaml", "kind: Secret\nstringData:\n  password: " + secret + "\n", true},
		{"YAML flow and escape", "text/yaml", `stringData: {"pass\x77ord": ` + secret + `}`, true},
		{"YAML alias key across documents", "application/x-yaml", "kind: Example\n---\nfield: &key password\nstringData: {*key : " + secret + "}\n", true},
		{"YAML misleading tag", "application/yaml", "password: !!null " + secret, true},
		{"YAML ordinary", "application/yaml", "kind: ConfigMap\ndata: {label: 'password: example'}\n", false},
		{"YAML numeric counter", "application/yaml", "token_count: 12", false},
		{"YAML quoted counter", "application/yaml", `token_count: "` + secret + `"`, true},
		{"YAML null password", "application/yaml", "password: null\nlabel: ordinary", false},
		{"YAML nested credential value", "application/yaml", "password:\n  - " + secret, true},
		{"YAML scalar sibling", "application/yaml", "data:\n  label: |\n    password: ordinary text\n  password: " + secret, true},
		{"YAML scalar content", "application/yaml", "data:\n  label: |\n    password: ordinary text\n  name: ordinary", false},
	} {
		t.Run(tc.name, func(t *testing.T) { gd2422CheckBody(t, tc.media, tc.body, tc.blocked) })
	}
	for _, name := range []string{"old_password", "new_password1", "new_password2"} {
		t.Run(name, func(t *testing.T) {
			gd2422CheckBody(t, "application/x-www-form-urlencoded", "user=fixture&"+name+"="+secret, true)
			gd2422CheckBody(t, "multipart/form-data; boundary=fixture", "--fixture\r\nContent-Disposition: form-data; name=\""+name+"\"\r\n\r\n"+secret+"\r\n--fixture--\r\n", true)
		})
	}
}

func TestGD2423StructuredBodyScanBudget(t *testing.T) {
	for media, body := range map[string]string{
		"application/graphql": "{ viewer { name } }",
		"application/yaml":    "name: ordinary",
	} {
		budget := scanBudget{remaining: len(body) - 1}
		var blocked *ExportBlockedError
		if err := checkStructuredTextCredentials(media, body, "$.body", &budget); !errors.As(err, &blocked) || blocked.Kind != "unsupported_encoding" {
			t.Errorf("%s exceeded the scan budget without being withheld: %v", media, err)
		}
	}
}

func TestGD2423UnclassifiedStructuredBodyWithheld(t *testing.T) {
	for media, body := range map[string]string{
		"application/graphql": `mutation { login(password: "unterminated) }`,
		"application/yaml":    "!<tag:yaml.org,2002:binary> cGFzc3dvcmQ=: opaque",
		"text/yaml":           "? password\n: opaque",
	} {
		budget := scanBudget{remaining: 1 << 20}
		var blocked *ExportBlockedError
		if err := checkStructuredTextCredentials(media, body, "$.body", &budget); !errors.As(err, &blocked) || blocked.Kind != "unsupported_encoding" {
			t.Errorf("%s was not withheld when its structure was unclassified: %v", media, err)
		}
	}
}

func TestGD2423SwiftHeaderExport(t *testing.T) {
	const name = "X-Storage-Pass"
	secret := strings.Join([]string{"opaque", "swift-password"}, "-")
	in := Tape{Script: []Step{{HTTP: &HTTP{Headers: map[string]string{name: secret, "Accept": "application/json"}}}}}
	if _, err := PrepareExport(in, false); err == nil {
		t.Error("unredacted export accepted a Swift password")
	}
	out, err := PrepareExport(in, true)
	if err != nil {
		t.Fatal(err)
	}
	if headers := out.Script[0].HTTP.Headers; headers[name] != "REDACTED" || headers["Accept"] != "application/json" {
		t.Error("export did not redact the Swift password while preserving Accept")
	}
}
