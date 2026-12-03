package signing

import (
	"regexp"
	"strings"
)

type credentialPattern struct {
	Kind   string
	Regexp *regexp.Regexp
	hints  []string
}

func (p credentialPattern) MatchString(value string) bool {
	return p.candidate(value) && p.Regexp.MatchString(value)
}

func (p credentialPattern) FindStringIndex(value string) []int {
	if !p.candidate(value) {
		return nil
	}
	return p.Regexp.FindStringIndex(value)
}

// Every match contains at least one hint. Skip regex execution on bulk nonmatches.
func (p credentialPattern) candidate(value string) bool {
	for _, hint := range p.hints {
		if strings.Contains(value, hint) {
			return true
		}
	}
	return false
}

var CredentialPatterns = []credentialPattern{
	{"anthropic", regexp.MustCompile(`sk-ant-[A-Za-z0-9_-]+`), []string{"sk-ant-"}},
	{"openai", regexp.MustCompile(`sk-[A-Za-z0-9_-]{20,}`), []string{"sk-"}},
	{"stripe", regexp.MustCompile(`(?:sk_live_|sk_test_|rk_live_|rk_test_|whsec_)[A-Za-z0-9_-]+`), []string{"sk_", "rk_", "whsec_"}},
	{"stripe_signature", regexp.MustCompile(`(?:t=[0-9]+,)?v[01]=[a-fA-F0-9]{64}`), []string{"v0=", "v1="}},
	{"aws", regexp.MustCompile(`AKIA[A-Z0-9]{16}`), []string{"AKIA"}},
	{"private_key", regexp.MustCompile(`(?s)-----BEGIN (?:(?:[A-Z0-9 ]* )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----.*?(?:-----END (?:(?:[A-Z0-9 ]* )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----|$)`), []string{"-----BEGIN "}},
	{"github", regexp.MustCompile(`(?:ghp_|gho_|ghu_|ghs_|ghr_|github_pat_)[A-Za-z0-9_]+`), []string{"gh", "github_pat_"}},
	{"bearer_jwt", regexp.MustCompile(`(?i:Bearer)\s+eyJ[A-Za-z0-9_.-]*`), []string{"eyJ"}},
	{"npm", regexp.MustCompile(`npm_[A-Za-z0-9]{36}`), []string{"npm_"}},
	{"gitlab", regexp.MustCompile(`(?:glpat|gldt)-[A-Za-z0-9_-]{20,}`), []string{"glpat-", "gldt-"}},
	{"slack", regexp.MustCompile(`(?:xox[bpas]|xapp|xoxe(?:\.xox[bp])?)-[A-Za-z0-9-]{10,}`), []string{"xox", "xapp-"}},
	{"aws", regexp.MustCompile(`ASIA[A-Z0-9]{16}`), []string{"ASIA"}},
	{"basic_auth", regexp.MustCompile(`(?im)(?:^|\r|[^!#$%&'*+.^_\x60|~A-Za-z0-9\r\n-])(?:Proxy-)?Authorization:[ \t]*Basic[ \t]+(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}(?:==)?|[A-Za-z0-9+/]{3}=?|[A-Za-z0-9+/]{4})(?:$|[^A-Za-z0-9+/=_-])`), []string{":"}},
}

var bearerHeader = regexp.MustCompile(`(?im)(?:^|\r|[^!#$%&'*+.^_\x60|~A-Za-z0-9\r\n-])(?:Proxy-)?Authorization:[ \t]*Bearer[ \t]+[^ \t\r\n]+`)

// MatchesBearerHeader identifies a Bearer credential in retained text.
func MatchesBearerHeader(text string) bool {
	return strings.ContainsRune(text, ':') && bearerHeader.MatchString(text)
}
