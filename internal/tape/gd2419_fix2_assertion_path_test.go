package tape

import (
	"slices"
	"testing"
)

func TestGD2419Fix2AssertionKeepsNumericCounterButHidesCredentialObject(t *testing.T) {
	body := []byte(`{"tokens":{"primary":17},"output_tokens":3}`)
	expected := map[string]any{"tokens.primary": 61, "output_tokens": 4}
	want := []string{"output_tokens: expected 4, got 3", "tokens.primary: expected REDACTED, got REDACTED"}
	if got := CheckAssertionJSON(body, expected, nil); !slices.Equal(got, want) {
		t.Errorf("unexpected mismatch diagnostics: %q", got)
	}
}
