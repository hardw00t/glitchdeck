package signing

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"testing"
)

func gd250Marker() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

func TestGD250Screening(t *testing.T) {
	marker := gd250Marker()
	if !SensitiveHeader("AeG-SaS-KeY") || SensitiveHeader("x-unrelated-key") {
		t.Error("header classification")
	}
	for _, raw := range []string{"https://hooks.slack.com/services/T123/B456/" + marker, "/services/T123/B456/" + marker, "/services%2FT123%2FB456%2F" + marker} {
		if strings.Contains(RedactQuery(raw), marker) || !FormURLHasCredential(raw) {
			t.Errorf("webhook path exposed: %s", raw)
		}
		nested := "next=" + url.QueryEscape(raw)
		if strings.Contains(RedactQuery("/?"+nested), marker) {
			t.Error("nested path exposed")
		}
	}
	if got := RedactQuery("/services/catalog/items/info"); got != "/services/catalog/items/info" {
		t.Errorf("ordinary path changed: %s", got)
	}
	for _, name := range []string{"JOB_TOKEN", "a.job_token", "a[job_token]"} {
		if strings.Contains(RedactQuery("/?"+name+"="+marker), marker) {
			t.Errorf("query exposed: %s", name)
		}
	}
	if RedactQuery("/?token_count=3") != "/?token_count=3" {
		t.Error("metadata changed")
	}
	if !HasPlainFormCredential("\ufeffPGPASSWORD="+marker+"\r\n") || HasPlainFormCredential("PGPASSWORD=\r\nMODE=ok") {
		t.Error("assignment classification")
	}
	for _, body := range []string{fmt.Sprintf(`[{"name":"AeG-SaS-KeY","value":%q}]`, marker), fmt.Sprintf(`[{"value":%q,"name":"AeG-SaS-KeY"}]`, marker), fmt.Sprintf(`[{"name":"ordinary","name":"AeG-SaS-KeY","value":%q}]`, marker)} {
		if !HasJSONCredential(body, nil) {
			t.Error("header pair exposed")
		}
	}
	if HasJSONCredential(`[{"name":"Authorization"},{"value":"ordinary"}]`, nil) || HasJSONCredential(`[{"name":"x-ordinary","value":"ordinary"}]`, nil) {
		t.Error("unrelated objects matched")
	}
}
func TestGD250WebhookAuthorityNormalization(t *testing.T) {
	marker := gd250Marker()
	for _, raw := range []string{
		"https://HOOKS.SLACK.COM.:443/services/T123/B456/" + marker,
		"https%3A%2F%2Fhooks.slack.com%2Fservices%2FT123%2FB456%2F" + marker,
	} {
		if strings.Contains(RedactQuery(raw), marker) {
			t.Error("webhook credential exposed")
		}
	}
	other := "https%3A%2F%2Fexample.com%2Fservices%2FT123%2FB456%2F" + marker
	if RedactQuery(other) != other {
		t.Error("non-webhook absolute URL changed")
	}
}

func FuzzGD250WebhookPath(f *testing.F) {
	f.Add("abc123", true)
	f.Add("%", true)
	f.Fuzz(func(t *testing.T, suffix string, escaped bool) {
		if len(suffix) > 512 {
			t.Skip()
		}
		marker := gd250Marker()
		raw := "/services/T123/B456/" + marker + url.PathEscape(suffix)
		if escaped {
			raw = "/services%2FT123%2FB456%2F" + marker + url.PathEscape(suffix)
		}
		if strings.Contains(RedactQuery(raw), marker) || strings.Contains(RedactQuery("/?next="+url.QueryEscape(raw)), marker) {
			t.Fatal("webhook path exposed")
		}
		absolute := "https%3A%2F%2Fhooks.slack.com%2Fservices%2FT123%2FB456%2F" + marker + url.PathEscape(suffix)
		if strings.Contains(RedactQuery(absolute), marker) {
			t.Fatal("encoded webhook authority exposed")
		}
		other := "https%3A%2F%2Fexample.com%2Fservices%2FT123%2FB456%2F" + marker
		if RedactQuery(other) != other {
			t.Fatal("unrelated encoded authority changed")
		}
	})
}
func FuzzGD250HAROrder(f *testing.F) {
	f.Add("opaque", true)
	f.Fuzz(func(t *testing.T, value string, reverse bool) {
		if len(value) > 1024 || value == "" {
			t.Skip()
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		var body string
		if reverse {
			body = `{"value":` + string(encoded) + `,"name":"Authorization"}`
		} else {
			body = `{"name":"Authorization","value":` + string(encoded) + `}`
		}
		if !HasJSONCredential(body, nil) {
			t.Fatal("header pair accepted")
		}
	})
}
