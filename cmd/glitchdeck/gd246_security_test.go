package main

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

// Q9: neither validate output stream may disclose credential-like labels.
func TestValidateScreensPublicLabels(t *testing.T) {
	label := "gh" + "p_" + strings.Repeat("X", 36)
	path := filepath.Join(t.TempDir(), "warning.yaml")
	doc := "version: 2\ntarget: demo\nname: " + label + "\nrules: [{id: " + label + ", fault: {type: rate-limit, params: {provider: anthropic, status: 418}}}]\n"
	if err := os.WriteFile(path, []byte(doc), 0600); err != nil {
		t.Fatal(err)
	}
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	defer writer.Close()
	old := os.Stderr
	defer func() { os.Stderr = old }()
	os.Stderr = writer
	code, out := launchOutput(t, "validate", "--json", path)
	writer.Close()
	message, err := io.ReadAll(reader)
	if err != nil || code != 0 || strings.Contains(out, label) || bytes.Contains(message, []byte(label)) ||
		!strings.Contains(out, `"name":"[redacted]"`) || !bytes.Contains(message, []byte("rules[0]")) {
		t.Fatal("validate did not screen labels while preserving the warning location")
	}
}

// Q11: an event already queued when the filter changes must be screened at output.
func TestJSONEventsApplyLatestFilter(t *testing.T) {
	bus := telemetry.New()
	_, events, stop := bus.Subscribe()
	bus.Publish("http_req", map[string]string{"path": "/queued"})
	bus.SetDataFilter(func(json.RawMessage) json.RawMessage { return json.RawMessage(`null`) })
	stop()
	var out bytes.Buffer
	writeJSONEvents(&out, bus, events)
	var result struct {
		Event telemetry.Event `json:"event"`
	}
	if err := json.Unmarshal(out.Bytes(), &result); err != nil || result.Event.ID != 1 || string(result.Event.Data) != "null" {
		t.Fatal("queued event was not screened before encoding")
	}
}
