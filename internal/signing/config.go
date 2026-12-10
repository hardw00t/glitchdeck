package signing

import (
	"fmt"
	"regexp"
	"strings"
)

type Config struct {
	Scheme    string `yaml:"scheme" json:"scheme"`
	SecretEnv string `yaml:"secret_env" json:"secret_env"`
	Mode      string `yaml:"mode,omitempty" json:"mode,omitempty"`
}

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func validSecretEnv(name string) bool {
	return envName.MatchString(name) && !strings.Contains(name, "whsec_") && !strings.Contains(name, "sk_") &&
		!strings.Contains(name, "rk_") && !strings.Contains(name, "pk_") && !MatchesCredential(name)
}

func (c Config) Validate(path string) error {
	if c.Scheme != "stripe" {
		return fmt.Errorf("%s.scheme: must be stripe", path)
	}
	if !validSecretEnv(c.SecretEnv) {
		return fmt.Errorf("%s.secret_env: must be a POSIX environment variable name, not a secret", path)
	}
	if c.Mode != "" && c.Mode != "fresh" && c.Mode != "preserve" {
		return fmt.Errorf("%s.mode: must be fresh or preserve", path)
	}
	return nil
}

func Parse(value any, path string) (Config, error) {
	var c Config
	fields, ok := value.(map[string]any)
	if !ok {
		return c, fmt.Errorf("%s: expected a mapping", path)
	}
	for name, value := range fields {
		var field *string
		switch name {
		case "scheme":
			field = &c.Scheme
		case "secret_env":
			field = &c.SecretEnv
		case "mode":
			field = &c.Mode
		case "secret":
			return c, fmt.Errorf("%s.secret: inline secrets are not allowed", path)
		default:
			return c, fmt.Errorf("%s: unknown signing field", path)
		}
		text, ok := value.(string)
		if !ok || text == "" {
			return c, fmt.Errorf("%s.%s: expected a nonempty string", path, name)
		}
		*field = text
	}
	return c, c.Validate(path)
}
