package tape

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

func TestGD250AssertionPairContext(t *testing.T) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		t.Fatal(err)
	}
	marker := hex.EncodeToString(b[:])
	body := []byte(fmt.Sprintf(`{"pair":{"name":"Authorization","name":"ordinary","value":%q},"safe":{"name":"x-public","value":"shown"}}`, marker))
	failures := strings.Join(CheckAssertionJSON(body, map[string]any{"pair.value": "expected-secret", "pair": "wrong", "safe.value": "different"}, nil), "\n")
	if strings.Contains(failures, marker) || strings.Contains(failures, "expected-secret") {
		t.Fatal("sensitive pair exposed")
	}
	if !strings.Contains(failures, `safe.value: expected "different", got "shown"`) {
		t.Fatal("benign pair lost")
	}
}
