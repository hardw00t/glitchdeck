package mcp

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/tape"
)

func TestGD2424ExecRecordScreensServerRegistry(t *testing.T) {
	if os.Getenv("GD2424_RECORD_CHILD") == "1" {
		proxyURL, err := url.Parse(os.Getenv("GLITCHDECK_PROXY_URL"))
		if err != nil {
			t.Fatal(err)
		}
		client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
		resp, err := client.Get(os.Getenv("GLITCHDECK_TARGET") + "/" + os.Getenv("GD2424_RECORD_VALUE"))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if _, err := io.Copy(io.Discard, resp.Body); err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("record request: status %d, read error %v", resp.StatusCode, err)
		}
		return
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "fixture response")
	}))
	defer upstream.Close()
	t.Setenv("GD2424_RECORD_CHILD", "1")
	t.Setenv("GD2424_RECORD_VALUE", "opaque-fixture-"+"record-key")
	dir := t.TempDir()
	s := NewServer(nil, nil, Options{Workdir: dir, AllowExec: true})
	p := proxy.New(nil, fault.Config{}, s.bus)
	s.setProxy(p)
	defer s.stop()
	(signing.Config{SecretEnv: "GD2424_RECORD_VALUE"}).ObserveSecret(p.SigningSensitive())

	for _, redact := range []bool{false, true} {
		t.Run(fmt.Sprint(redact), func(t *testing.T) {
			name := fmt.Sprintf("record-%t.yaml", redact)
			args, err := json.Marshal(map[string]any{
				"tape_yaml": "version: 2\ntarget: " + upstream.URL + "\n",
				"mode":      "record", "tape_out": name, "redact_secrets": redact,
				"command": []string{os.Args[0], "-test.run=^TestGD2424ExecRecordScreensServerRegistry$"},
			})
			if err != nil {
				t.Fatal(err)
			}
			run, failure, problem := s.prepareExec(args)
			if run == nil {
				t.Fatalf("prepare: %v %v", failure, problem)
			}
			result := run(t.Context())
			if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
				t.Errorf("recording destination should not exist, stat error = %v", err)
			}
			if e, _ := result["error"].(map[string]string); e["code"] != "EXPORT_BLOCKED" {
				t.Errorf("error code = %q, want EXPORT_BLOCKED", e["code"])
			}
		})
	}
}

func TestGD2424ExecRecordFenceRejectsRegistryChanges(t *testing.T) {
	t.Setenv("GD2424_FENCE_KEY", "opaque-fixture-"+"fence-key")
	for _, change := range []string{"origin revision", "current revision", "proxy generation"} {
		t.Run(change, func(t *testing.T) {
			s := NewServer(nil, nil, Options{})
			s.setProxy(proxy.New(nil, fault.Config{}, s.bus))
			defer s.stop()
			current := s.tapeRegistry().registry
			var origin signing.Sensitive
			fence, err := s.guardExecRecording(&origin, tape.Tape{}, false)
			if err != nil {
				t.Fatal(err)
			}
			key := signing.Config{SecretEnv: "GD2424_FENCE_KEY"}
			switch change {
			case "origin revision":
				key.ObserveSecret(&origin)
			case "current revision":
				key.ObserveSecret(current)
			case "proxy generation":
				s.stop()
			}
			committed := false
			published, err := fence(nil, func() error {
				committed = true
				return nil
			})
			if committed || published || err != nil {
				t.Fatalf("stale recording fence: committed=%t published=%t err=%v", committed, published, err)
			}
		})
	}
}
