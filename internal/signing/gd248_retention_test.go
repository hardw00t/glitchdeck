package signing

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"strings"
	"testing"
)

func TestGD248_T4_RetainCompressedObservation(t *testing.T) {
	digest := strings.Repeat("01abcd23", 8)
	unrelated := strings.Repeat("45def678", 8)
	var previous Sensitive
	previous.addDigest(digest)
	previous.addDigest(unrelated)

	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	_, _ = writer.Write([]byte(digest))
	if writer.Close() != nil {
		t.Fatal("compressing fixture failed")
	}
	encoded := base64.StdEncoding.EncodeToString(compressed.Bytes())
	var retained Sensitive
	retained.RetainMatchingFrom(&previous, []string{"ordinary prefix " + encoded})
	if !retained.Matches(digest) || retained.Matches(unrelated) {
		t.Fatal("reset did not retain only the observation present in the rule")
	}

	var uncertain Sensitive
	uncertain.RetainMatchingFrom(&previous, []string{base64.StdEncoding.EncodeToString(compressed.Bytes()[:5])})
	if !uncertain.Matches(digest) || !uncertain.Matches(unrelated) {
		t.Fatal("an incomplete compressed scan discarded observations")
	}
}
