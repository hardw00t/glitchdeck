package signing

// MatchesCredential reports whether value contains a recognized credential pattern.
func MatchesCredential(value string) bool {
	for _, pattern := range CredentialPatterns {
		if pattern.MatchString(value) {
			return true
		}
	}
	return basicAuthPattern.MatchString(value)
}
