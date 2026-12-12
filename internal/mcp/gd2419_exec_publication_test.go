package mcp

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

func TestGD2419ExecScreensLiveRegistryAtPublication(t *testing.T) {
	secret := "fixture-" + "exec-private-value"
	t.Setenv("GD2419_EXEC_SECRET", secret)
	s := NewServer(nil, nil, Options{AllowExec: true, Workdir: t.TempDir()})
	s.bus = telemetry.New()
	s.setProxy(proxy.New(nil, fault.Config{}, s.bus))
	defer s.stop()
	args, _ := json.Marshal(map[string]any{"tape_yaml": execTape, "command": []string{"sh", "-c", "printf '%s' \"$GD2419_EXEC_SECRET\"; printf '%s' \"$GD2419_EXEC_SECRET\" >&2"}, "allow_zero_traffic": true})
	run, _, problem := s.prepareExec(args)
	if problem != nil || run == nil {
		t.Fatalf("prepare: %v", problem)
	}
	value := run(t.Context())
	publication := publicationToolResult("exec_run", value)
	if value["stdout"] != secret || value["stderr"] != secret {
		t.Fatalf("fixture did not capture both streams: %#v", value)
	}
	(signing.Config{SecretEnv: "GD2419_EXEC_SECRET"}).ObserveSecret(s.p.SigningSensitive())
	data, err := json.Marshal(publication)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(secret)) {
		t.Fatalf("exec output exposed live signing material: %s", data)
	}
	if !bytes.Contains(data, []byte(`"structuredContent"`)) {
		t.Fatalf("missing structured result: %s", data)
	}
}

func TestGD2419ExecScreenDoesNotTreatWholeReplyAsOneLabel(t *testing.T) {
	const secret = "registered fixture key"
	t.Setenv("GD2419_MCP_REPLY_KEY", secret)
	var registry signing.Sensitive
	(signing.Config{SecretEnv: "GD2419_MCP_REPLY_KEY"}).ObserveSecret(&registry)
	reply := map[string]any{"stdout": strings.Repeat("a", 4096), "exec": map[string]any{"warnings": []string{"100% complete"}}}
	if execReplyContainsSigningMaterial(reply, &registry) {
		t.Fatal("ordinary reply was suppressed")
	}
	reply["exec"] = map[string]any{"warnings": []string{secret}}
	if !execReplyContainsSigningMaterial(reply, &registry) {
		t.Fatal("missing registered material in a nested field")
	}
}

func TestGD2419MCPExecFenceChecksEmptyProxyGeneration(t *testing.T) {
	var out bytes.Buffer
	s := NewServer(nil, &out, Options{})
	empty := s.tapeRegistry()
	data := []byte("{}\n")
	written, err := s.writeFenced(empty, data)
	if !written || err != nil || !bytes.Equal(out.Bytes(), data) {
		t.Fatalf("empty proxy generation did not preserve wire bytes: written=%t err=%v", written, err)
	}
	out.Reset()
	s.setProxy(proxy.New(nil, fault.Config{}, nil))
	defer s.stop()
	written, err = s.writeFenced(empty, data)
	if written || err != nil || out.Len() != 0 {
		t.Fatalf("stale empty proxy generation published: written=%t err=%v", written, err)
	}
}
