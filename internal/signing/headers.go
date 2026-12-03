package signing

import "strings"

// SensitiveHeader reports headers whose values must not be recorded or reported.
func SensitiveHeader(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	return explicitSensitiveHeader(name) || strings.Contains(name, "secret") || strings.Contains(name, "token") || strings.Contains(name, "api-key") || strings.Contains(name, "apikey") || strings.Contains(name, "signature")
}

func explicitSensitiveHeader(name string) bool {
	switch name {
	case "authorization", "proxy-authorization", "cookie", "set-cookie", "x-registry-auth", "x-registry-config", "ocp-apim-subscription-key", "x-clickhouse-key", "x-functions-key", "dd-application-key", "x-auth-key", "x-auth-user-service-key", "fastly-key", "x-jfrog-art-api", "x-amz-server-side-encryption-customer-key", "x-amz-server-side-encryption-customer-key-md5", "x-amz-copy-source-server-side-encryption-customer-key", "x-amz-copy-source-server-side-encryption-customer-key-md5",
		"x-goog-encryption-key", "x-goog-copy-source-encryption-key", "x-ms-encryption-key", "x-tableau-auth", "x-parse-master-key", "x-parse-read-only-master-key", "es-secondary-authorization", "x-ms-copy-source-authorization", "vmware-api-session-id",
		"x-hasura-access-key", "cf-access-jwt-assertion", "x-storage-pass":
		return true
	}
	scope, ok := strings.CutSuffix(strings.TrimSuffix(name, "-2"), "-meta-temp-url-key")
	return ok && (scope == "x-account" || scope == "x-container")
}
