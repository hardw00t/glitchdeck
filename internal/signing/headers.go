package signing

import "strings"

// SensitiveHeader reports headers whose values must not be recorded or reported.
func SensitiveHeader(name string) bool {
	name = strings.ToLower(strings.TrimSpace(name))
	switch name {
	case "authorization", "proxy-authorization", "cookie", "set-cookie", "x-registry-auth", "x-registry-config", "ocp-apim-subscription-key", "x-clickhouse-key", "x-functions-key", "dd-application-key", "x-auth-key", "fastly-key", "x-jfrog-art-api", "x-amz-server-side-encryption-customer-key", "x-amz-server-side-encryption-customer-key-md5", "x-amz-copy-source-server-side-encryption-customer-key", "x-amz-copy-source-server-side-encryption-customer-key-md5":
		return true
	}
	return strings.Contains(name, "secret") || strings.Contains(name, "token") || strings.Contains(name, "api-key") || strings.Contains(name, "apikey") || strings.Contains(name, "signature")
}
