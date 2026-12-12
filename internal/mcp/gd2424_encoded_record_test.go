package mcp

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/tape"
)

func TestGD2424RecordingScreensEncodedAssertion(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "fixture response")
	}))
	defer upstream.Close()
	t.Setenv("GD2424_RECORD_CHILD", "1")
	t.Setenv("GD2424_RECORD_VALUE", "ordinary")
	secret := "571398" + "246503"
	t.Setenv("GD2424_DECIMAL_KEY", secret)
	dir := t.TempDir()
	s := NewServer(nil, nil, Options{Workdir: dir, AllowExec: true})
	p := proxy.New(nil, fault.Config{}, s.bus)
	s.setProxy(p)
	defer s.stop()
	(signing.Config{SecretEnv: "GD2424_DECIMAL_KEY"}).ObserveSecret(p.SigningSensitive())
	args, err := json.Marshal(map[string]any{
		"tape_yaml": "version: 2\ntarget: " + upstream.URL + "\nassertions: [{http_get: /, json_eq: {value: " + secret + "}}]\n",
		"mode":      "record", "tape_out": "record.yaml",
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
	if _, err := os.Stat(filepath.Join(dir, "record.yaml")); !os.IsNotExist(err) {
		t.Errorf("unsafe recording must not be published, stat error = %v", err)
	}
	if e, _ := result["error"].(map[string]string); e["code"] != "EXPORT_BLOCKED" {
		t.Errorf("error code = %q, want EXPORT_BLOCKED", e["code"])
	}
}

func TestGD2424RecordingScreensDistinctRegistries(t *testing.T) {
	for _, useOrigin := range []bool{true, false} {
		t.Run(fmt.Sprintf("origin=%t", useOrigin), func(t *testing.T) {
			s := NewServer(nil, nil, Options{})
			p := proxy.New(nil, fault.Config{}, s.bus)
			s.setProxy(p)
			defer s.stop()
			var origin signing.Sensitive
			registry := p.SigningSensitive()
			if useOrigin {
				registry = &origin
			}
			secret := "571398" + "246503"
			t.Setenv("GD2424_REGISTRY_KEY", secret)
			(signing.Config{SecretEnv: "GD2424_REGISTRY_KEY"}).ObserveSecret(registry)
			fence, err := s.guardExecRecording(&origin, tape.Tape{}, false)
			if err != nil {
				t.Fatal(err)
			}
			published, err := fence([]byte("value: "+secret+"\n"), func() error {
				t.Error("unsafe recording reached the write callback")
				return nil
			})
			var blocked *tape.ExportBlockedError
			if published || !errors.As(err, &blocked) || blocked.Kind != "signing_material" {
				t.Fatalf("published = %t, error = %v; want signing material block", published, err)
			}
		})
	}
}
