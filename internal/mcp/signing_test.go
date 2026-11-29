package mcp

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestStripeSigningMCP(t *testing.T) {
	const env = "STRIPE_WEBHOOK_SECRET"
	secret := "whsec_" + "live_" + strings.Repeat("x", 20)
	t.Setenv(env, secret)
	call := func(tool string, args map[string]any) string {
		t.Helper()
		raw, err := json.Marshal(args)
		if err != nil {
			t.Fatal(err)
		}
		input := fmt.Sprintf(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":%q,"arguments":%s}}`+"\n", tool, raw)
		var out strings.Builder
		if err := NewServer(strings.NewReader(input), &out, Options{Workdir: "../../examples"}).Serve(); err != nil {
			t.Fatal(err)
		}
		text := out.String()
		if !json.Valid([]byte(text)) || strings.Contains(text, secret) || strings.Contains(text, "v1=") {
			t.Fatalf("%s exposed signing data or did not return JSON", tool)
		}
		return text
	}
	for _, body := range []string{
		"script: [{http: {path: /, signing: {scheme: stripe, secret_env: " + secret + "}}}]",
		"script: [{http: {path: /, signing: *" + secret + "}}]",
		"rules: [{id: dup, fault: {type: dup-webhook, params: {signing: {scheme: stripe, secret: " + secret + "}}}}]",
	} {
		text := call("tape_validate", map[string]any{"tape_yaml": "version: 2\ntarget: demo\n" + body})
		if !strings.Contains(text, `"isError":true`) || !strings.Contains(text, "signing.secret") && !strings.Contains(text, "undefined alias") {
			t.Fatal("tape_validate did not report the invalid signing field")
		}
	}
	var received atomic.Int32
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Stripe-Signature"), ",v1=") {
			received.Add(1)
		}
	}))
	defer app.Close()
	args := map[string]any{"tape_path": "tapes/your-app-stripe-signed-replay.tape.yaml", "target": app.URL}
	if text := call("tape_run", args); received.Load() != 2 || !strings.Contains(text, `"ok":true`) {
		t.Fatal("tape_run did not deliver the signed original and replay")
	}
	t.Setenv(env, "")
	if text := call("tape_run", args); received.Load() != 2 || !strings.Contains(text, "signing_secret_missing") || !strings.Contains(text, env) {
		t.Fatal("tape_run did not report the missing signing env")
	}
}
