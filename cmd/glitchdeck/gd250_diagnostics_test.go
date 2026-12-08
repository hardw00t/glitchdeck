package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func gd250Marker(t *testing.T) string {
	t.Helper()
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func TestGD250IncompleteDiagnostics(t *testing.T) {
	marker := gd250Marker(t)
	for _, doc := range []string{
		"version: 2\ntarget: demo\nincomplete: true\nincomplete_reason: \"" + marker + "\\ninjected\"\n",
		"version: 3\ntarget: demo\ntruncated: true\ndropped_entries: 1\nincomplete_reason: \"" + marker + "\\ninjected\"\n",
	} {
		path := filepath.Join(t.TempDir(), "input.yaml")
		if err := os.WriteFile(path, []byte(doc), 0600); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{"validate", path}, {"validate", "--json", path}} {
			code, out := launchOutput(t, args...)
			if code != 2 || strings.Contains(out, marker) || strings.Contains(out, "injected") {
				t.Fatalf("unsafe validation output: exit=%d output=%q", code, out)
			}
		}
		report := filepath.Join(t.TempDir(), "report.json")
		reader, writer, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		old := os.Stderr
		os.Stderr = writer
		code, output := launchOutput(t, "test", "--json", "--report", report, path)
		os.Stderr = old
		writer.Close()
		diagnostic, err := io.ReadAll(reader)
		reader.Close()
		if err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(report)
		if err != nil {
			t.Fatal(err)
		}
		reportCode, annotation := launchOutput(t, "report", "--github", report)
		for _, published := range []string{output, string(diagnostic), string(raw), annotation} {
			if code != 2 || reportCode != 0 || strings.Contains(published, marker) || strings.Contains(published, "injected") {
				t.Fatal("unsafe incomplete tape diagnostic")
			}
		}
	}
}

func TestGD250MismatchPublishedReports(t *testing.T) {
	marker := gd250Marker(t)
	bearer := "Authorization: Bearer " + marker
	for _, side := range []string{"actual", "expected", "label", "encoded", "benign"} {
		t.Run(side, func(t *testing.T) {
			actual, expected, key := "ordinary-actual", "ordinary-expected", "field"
			switch side {
			case "actual":
				actual = bearer
			case "expected":
				expected = bearer
			case "label":
				key = bearer
			case "encoded":
				actual = "Authorization%3A%20Bearer%20" + marker
			}
			app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = json.NewEncoder(w).Encode(map[string]string{key: actual})
			}))
			defer app.Close()
			keyJSON, _ := json.Marshal(key)
			expectedJSON, _ := json.Marshal(expected)
			doc := "version: 2\nassertions:\n  - name: check\n    http_get: /\n    json_eq: {" + string(keyJSON) + ": " + string(expectedJSON) + "}\n"
			dir := t.TempDir()
			path := filepath.Join(dir, "input.yaml")
			report := filepath.Join(dir, "report.json")
			if err := os.WriteFile(path, []byte(doc), 0600); err != nil {
				t.Fatal(err)
			}
			code, out := launchOutput(t, "test", "--json", "--target", app.URL, "--report", report, path)
			raw, err := os.ReadFile(report)
			if err != nil {
				t.Fatal(err)
			}
			if code != 1 || strings.Contains(out, marker) || strings.Contains(string(raw), marker) {
				t.Fatalf("unsafe published mismatch: exit=%d stdout=%q report=%q", code, out, raw)
			}
			if side == "benign" && (!strings.Contains(out, actual) || !strings.Contains(out, expected)) {
				t.Fatal("ordinary mismatch lost its diagnostic values")
			}
			reportCode, annotation := launchOutput(t, "report", "--github", report)
			if reportCode != 0 || strings.Contains(annotation, marker) {
				t.Fatal("CI annotation exposed mismatch value")
			}
		})
	}
}
