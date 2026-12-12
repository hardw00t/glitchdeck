package mcp

import (
	"encoding/json"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/signing"
)

func TestGD2419Fix2NumericReplyWithAbsentRegistry(t *testing.T) {
	secret := "7134" + "87269"
	t.Setenv("GD2419_FIX2_NUMERIC_KEY", secret)
	var origin signing.Sensitive
	(signing.Config{SecretEnv: "GD2419_FIX2_NUMERIC_KEY"}).ObserveSecret(&origin)
	for _, tc := range []struct {
		number json.Number
		unsafe bool
	}{
		{"42", false},
		{json.Number(secret), true},
	} {
		if got := execReplyContainsSigningMaterial(map[string]any{"child_exit": tc.number}, nil, &origin); got != tc.unsafe {
			t.Errorf("numeric reply screening = %t, want %t", got, tc.unsafe)
		}
	}
}
