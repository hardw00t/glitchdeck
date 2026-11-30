package mcp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hardw00t/glitchdeck/internal/tape"
)

func TestGD2410TapeRunTargetAuthority(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer upstream.Close()
	for _, override := range []bool{false, true} {
		target := upstream.URL + "/private"
		doc := tape.Tape{Version: 2, Target: target}
		arg := ""
		if override {
			doc.Target = "demo"
			arg = target
		}
		result := runTape(context.Background(), doc, "fixture", arg, 3*time.Second, false)
		if result["error"] != nil || result["target"] != upstream.URL {
			t.Fatalf("override %v: %#v", override, result)
		}
	}
}

func TestGD2410TapeRunErrorsAreContentFree(t *testing.T) {
	dir := t.TempDir()
	s := NewServer(nil, nil, Options{Workdir: dir})
	secret := "fixture-" + strings.Repeat("z", 24)
	invalid := "version: 2\ntarget: demo\nassertions: [{name: " + secret + "}]\n"
	if err := os.WriteFile(filepath.Join(dir, "invalid.yaml"), []byte(invalid), 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range []map[string]string{
		{"tape_path": secret},
		{"tape_path": "invalid.yaml"},
		{"tape_yaml": invalid},
		{"tape_yaml": "version: 2\ntarget: demo\nname: [" + secret},
	} {
		raw, _ := json.Marshal(args)
		_, result, problem := s.prepareTapeRun(raw)
		data, _ := json.Marshal(result)
		if problem != nil || result["error"] == nil || strings.Contains(string(data), secret) {
			t.Fatalf("unexpected error: %s", data)
		}
	}
}
