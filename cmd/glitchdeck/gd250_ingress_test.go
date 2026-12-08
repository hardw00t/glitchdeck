package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

const gd250ChildMarkerEnv = "GD250_CHILD_MARKER"
const gd250TokenEnv = "GD250_INGRESS_TEST_KEY"

func TestGD250IngressChildFixture(t *testing.T) {
	if path := os.Getenv(gd250ChildMarkerEnv); path != "" {
		if err := os.WriteFile(path, []byte(os.Getenv("NO_PROXY")+"\n"+os.Getenv("no_proxy")), 0600); err != nil {
			os.Exit(11)
		}
		if _, found := os.LookupEnv(gd250TokenEnv); found {
			os.Exit(12)
		}
		os.Exit(0)
	}
}

func TestGD250IngressLaunchers(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) }))
	defer up.Close()
	var raw [24]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	token := hex.EncodeToString(raw[:])
	const signingEnv = "GD250_INGRESS_SIGNING_KEY"
	t.Setenv(signingEnv, token)
	t.Setenv(gd250TokenEnv, token)
	t.Setenv("GD250_EMPTY", "")
	t.Setenv("GD250_INVALID", "bad,"+token)
	const rule = `  - id: delivery
    enabled: false
    fault:
      type: dup-webhook
      params:
        signing: {scheme: stripe, secret_env: GD250_INGRESS_SIGNING_KEY}
`
	base := "version: 2\ntarget: " + up.URL + "\n"
	timeline := "config_changes:\n- before_seq: 1\n  rules:\n    " + strings.ReplaceAll(strings.TrimSuffix(rule, "\n"), "\n", "\n    ") + "\n"
	for _, tc := range []struct {
		name, cmd, listen, body, want string
		flags                         []string
	}{
		{"proxy-disabled", "proxy", ":0", "rules:\n" + rule, "shared listener", nil},
		{"demo-disabled", "demo", ":0", "rules:\n" + rule, "shared listener", []string{"--tls=false", "--app=127.0.0.1:0"}},
		{"exec-disabled", "exec", ":0", "rules:\n" + rule, "shared listener", []string{"--allow-remote"}},
		{"exec-timeline", "exec", ":0", timeline, "shared listener", []string{"--allow-remote"}},
		{"proxy-insecure", "proxy", "127.0.0.1:0", "rules:\n" + rule, "TLS verification", []string{"--insecure-upstream"}},
		{"exec-same", "exec", "127.0.0.1:0", "rules:\n" + rule, "must differ", []string{"--ingress-token-env=" + gd250TokenEnv}},
		{"proxy-unset", "proxy", "127.0.0.1:0", "", "invalid ingress token", []string{"--ingress-token-env=GD250_UNSET_" + token}},
		{"proxy-invalid-name", "proxy", "127.0.0.1:0", "", "invalid ingress token", []string{"--ingress-token-env=bad " + token}},
		{"exec-empty-name", "exec", "127.0.0.1:0", "", "invalid ingress token", []string{"--ingress-token-env="}},
		{"exec-empty-value", "exec", "127.0.0.1:0", "", "invalid ingress token", []string{"--ingress-token-env=GD250_EMPTY"}},
		{"exec-invalid-value", "exec", "127.0.0.1:0", "", "invalid ingress token", []string{"--ingress-token-env=GD250_INVALID"}},
		{"exec-does-not-inherit", "exec", "127.0.0.1:0", "", "", []string{"--ingress-token-env=" + gd250TokenEnv, "--allow-zero-traffic"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path, marker := filepath.Join(dir, "input.yaml"), filepath.Join(dir, "started")
			if err := os.WriteFile(path, []byte(base+tc.body), 0600); err != nil {
				t.Fatal(err)
			}
			t.Setenv(gd250ChildMarkerEnv, marker)
			args := []string{"-test.run=^TestFix3CLIHelper$", "--", tc.cmd, "--json", "--tape", path, "--listen", tc.listen}
			args = append(args, tc.flags...)
			if tc.cmd == "exec" {
				args = append(args, "--", os.Args[0], "-test.run=^TestGD250IngressChildFixture$")
			} else {
				args = append(args, "--target", up.URL, "--ui=127.0.0.1:0")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			defer cancel()
			out, err := exec.CommandContext(ctx, os.Args[0], args...).CombinedOutput()
			if bytes.Contains(out, []byte(token)) {
				t.Fatal("ingress credential was disclosed")
			}
			if tc.want == "" {
				if err != nil {
					t.Fatalf("child failure: %v %s", err, out)
				}
				if _, err := os.Stat(marker); err != nil {
					t.Fatal(err)
				}
				return
			}
			if exit, ok := err.(*exec.ExitError); !ok || exit.ExitCode() != 2 || !bytes.Contains(out, []byte(tc.want)) || bytes.Contains(out, []byte(`"type":"ready"`)) {
				t.Fatalf("expected startup refusal: %v %s", err, out)
			}
			if _, err := os.Stat(marker); !os.IsNotExist(err) {
				t.Fatal("child started after invalid deployment")
			}
		})
	}
}

func TestGD250VerifierDoesNotEnterDerivedBypassOrBrowser(t *testing.T) {
	var raw [24]byte
	if _, err := rand.Read(raw[:]); err != nil {
		t.Fatal(err)
	}
	token := hex.EncodeToString(raw[:])
	dir := t.TempDir()
	input, marker := filepath.Join(dir, "input.yaml"), filepath.Join(dir, "started")
	t.Setenv(gd250ChildMarkerEnv, marker)
	if err := os.WriteFile(input, []byte("version: 2\ntarget: http://127.0.0.1:1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	run := func(args ...string) (out, child []byte) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], append([]string{"-test.run=^TestFix3CLIHelper$", "--"}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("launcher failed: %v", err)
		}
		child, err = os.ReadFile(marker)
		if err != nil {
			t.Fatal(err)
		}
		return out, child
	}
	t.Run("derived bypass", func(t *testing.T) {
		t.Setenv("NO_PROXY", token)
		out, child := run("exec", "--json", "--tape", input, "--ingress-token-env=NO_PROXY", "--allow-zero-traffic", "--", os.Args[0], "-test.run=^TestGD250IngressChildFixture$")
		if bytes.Contains(out, []byte(token)) || bytes.Contains(child, []byte(token)) {
			t.Fatal("verifier leaked via derived bypass")
		}
	})
	t.Run("browser opener", func(t *testing.T) {
		if runtime.GOOS != "linux" {
			t.Skip("fixture replaces the Linux browser opener")
		}
		t.Setenv(gd250TokenEnv, token)
		t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
		opener := "#!/bin/sh\nprintf '%s' \"${" + gd250TokenEnv + "-unset}\" > \"$" + gd250ChildMarkerEnv + "\"\nkill -TERM \"$PPID\"\n"
		if err := os.WriteFile(filepath.Join(dir, "xdg-open"), []byte(opener), 0700); err != nil {
			t.Fatal(err)
		}
		_, child := run("proxy", "--listen=127.0.0.1:0", "--ui=127.0.0.1:0", "--target=http://127.0.0.1:1", "--open", "--ingress-token-env="+gd250TokenEnv)
		if string(child) != "unset" {
			t.Fatal("browser opener inherited the verifier")
		}
	})
}
