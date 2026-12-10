package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGD250AssertionHeaderPairLeafPublication(t *testing.T) {
	marker := gd250Marker(t)
	for _, name := range []string{`"name":"Authorization"`, `"name":"Authorization","name":"ordinary"`, `"name":"ordinary","name":"Authorization"`} {
		t.Run(fmt.Sprint(len(name), name[8]), func(t *testing.T) {
			app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				fmt.Fprintf(w, `{"pair":{%s,"value":%q},"ordinary":"public"}`, name, marker)
			}))
			defer app.Close()
			dir := t.TempDir()
			path, report := filepath.Join(dir, "tape.yaml"), filepath.Join(dir, "report.json")
			doc := "version: 2\nassertions:\n  - name: check\n    http_get: /\n    json_eq: {pair.value: expected-secret, ordinary: different}\n"
			if err := os.WriteFile(path, []byte(doc), 0600); err != nil {
				t.Fatal(err)
			}
			code, out := launchOutput(t, "test", "--json", "--target", app.URL, "--report", report, path)
			raw, err := os.ReadFile(report)
			if err != nil {
				t.Fatal(err)
			}
			reportCode, annotation := launchOutput(t, "report", "--github", report)
			if code != 1 || reportCode != 0 || strings.Contains(out, marker) || strings.Contains(string(raw), marker) || strings.Contains(annotation, marker) || strings.Contains(out, "expected-secret") {
				t.Fatal("header pair value exposed in published mismatch")
			}
			if !strings.Contains(out, "public") || !strings.Contains(out, "different") {
				t.Fatal("ordinary mismatch lost")
			}
		})
	}
}
