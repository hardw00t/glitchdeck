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
	if p.Kind == "private_key" {
		start, end := PrivateKeyArmorSpan(value)
		if start < 0 {
			return nil
		}
		if end < 0 {
			end = len(value)
		}
		return []int{start, end}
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

const privateKeyLabel = `((?:[A-Z0-9 ]* )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)`

var (
	privateKeyOpener = regexp.MustCompile(`-----BEGIN ` + privateKeyLabel + `-----`)
	privateKeyMarker = regexp.MustCompile(`-----(BEGIN|END) ` + privateKeyLabel + `-----`)
)

// PrivateKeyArmorSpan returns the first opener and its matching close. A negative
// end means the armor boundary is ambiguous; a negative start means no opener.
func PrivateKeyArmorSpan(text string) (start, end int) {
	if !strings.Contains(text, "-----BEGIN ") {
		return -1, -1
	}
	open := privateKeyOpener.FindStringSubmatchIndex(text)
	if open == nil {
		return -1, -1
	}
	if !standaloneArmorLine(text, open[0], open[1]) {
		return open[0], -1
	}
	label := text[open[2]:open[3]]
	for offset := open[1]; offset < len(text); {
		m := privateKeyMarker.FindStringSubmatchIndex(text[offset:])
		if m == nil {
			break
		}
		from, to := offset+m[0], offset+m[1]
		if standaloneArmorLine(text, from, to) {
			if text[offset+m[2]] != 'E' || text[offset+m[4]:offset+m[5]] != label {
				break
			}
			return open[0], to
		}
		offset = to
	}
	return open[0], -1
}

func standaloneArmorLine(text string, start, end int) bool {
	return (start == 0 || text[start-1] == '\n') &&
		(end == len(text) || text[end] == '\n' || strings.HasPrefix(text[end:], "\r\n"))
}

var CredentialPatterns = []credentialPattern{
	{"anthropic", regexp.MustCompile(`sk-ant-[A-Za-z0-9_-]+`), []string{"sk-ant-"}},
	{"openai", regexp.MustCompile(`sk-[A-Za-z0-9_-]{20,}`), []string{"sk-"}},
	{"stripe", regexp.MustCompile(`(?:sk_live_|sk_test_|rk_live_|rk_test_|whsec_)[A-Za-z0-9_-]+`), []string{"sk_", "rk_", "whsec_"}},
	{"stripe_signature", regexp.MustCompile(`(?:t=[0-9]+,)?v[01]=[a-fA-F0-9]{64}`), []string{"v0=", "v1="}},
	{"aws", regexp.MustCompile(`AKIA[A-Z0-9]{16}`), []string{"AKIA"}},
	{"private_key", privateKeyOpener, []string{"-----BEGIN "}},
	{"github", regexp.MustCompile(`(?:ghp_|gho_|ghu_|ghs_|ghr_|github_pat_)[A-Za-z0-9_]+`), []string{"gh", "github_pat_"}},
	{"bearer_jwt", regexp.MustCompile(`(?i:Bearer)\s+eyJ[A-Za-z0-9_.-]*`), []string{"eyJ"}},
	{"google_oauth", regexp.MustCompile(`ya29\.[A-Za-z0-9_-]{20,1000}`), []string{"ya29."}},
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
