package signing

import "testing"

func TestGD2415NumericCredentialMembers(t *testing.T) {
	for _, tc := range []struct {
		body string
		want bool
	}{
		{`{"sessionToken":123}`, true},
		{`{"sessionToken":false}`, true},
		{`{"max_tokens":123,"totalTokens":42,"token_count":3,"promptTokenCount":4}`, false},
		{`{"access_tokens":["opaque"],"total_tokens":1}`, true},
		{`{"totalTokens":{"primary":"opaque"}}`, true},
		{`{"X-Auth-Tokens":123}`, true},
		{`{"max_tokens":"opaque"}`, true},
		{`{"sessionToken":"","Authorization":[],"token":null}`, false},
	} {
		if got := HasJSONCredential(tc.body, nil); got != tc.want {
			t.Errorf("%s: got %v want %v", tc.body, got, tc.want)
		}
	}
}
