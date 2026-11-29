package signing

import "regexp"

var npmCredential = regexp.MustCompile(`npm_[A-Za-z0-9]{36}`)
var awsSessionCredential = regexp.MustCompile(`ASIA[A-Z0-9]{16}`)

// MatchesCredential reports whether value contains a recognized credential pattern.
func MatchesCredential(value string) bool {
	for _, pattern := range CredentialPatterns {
		if pattern.Regexp.MatchString(value) {
			return true
		}
	}
	return npmCredential.MatchString(value) || awsSessionCredential.MatchString(value)
}
