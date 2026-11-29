package signing

import (
	"fmt"
	"strings"
	"testing"
)

func TestConfigRejectsCredentialPrefixesAnywhere(t *testing.T) {
	for _, prefix := range []string{"whsec_", "sk_", "rk_", "pk_"} {
		name := "ENV_" + prefix + strings.Repeat("x", 20)
		if err := (Config{Scheme: "stripe", SecretEnv: name}).Validate("signing"); err == nil || strings.Contains(err.Error(), name) {
			t.Fatal("credential-like environment name accepted or disclosed")
		}
	}
}

func TestCaptureInheritsSessionDigestOverflow(t *testing.T) {
	var session Sensitive
	for i := range 16384 {
		session.addDigest(fmt.Sprintf("%064x", i))
	}
	capture := session.StartCapture()
	session.addDigest(fmt.Sprintf("%064x", 16384))
	unknown := strings.Repeat("f", 64)
	if !capture.Matches(unknown) {
		t.Fatal("active capture did not inherit session digest overflow")
	}
	later := session.StartCapture()
	if !later.Matches(unknown) {
		t.Fatal("new capture did not inherit session digest overflow")
	}
	newDigest := strings.Repeat("e", 64)
	session.addDigest(newDigest)
	if _, ok := later.digests[newDigest]; !ok {
		t.Fatal("inherited overflow prevented recording a new exact digest")
	}
	if later.digestOverflow {
		t.Fatal("inherited overflow changed capture-local overflow")
	}
}
