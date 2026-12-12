package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/hardw00t/glitchdeck/internal/execrun"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/tape"
)

type tapeRegistrySnapshot struct {
	generation uint64
	registry   *signing.Sensitive
	revision   uint64
}

func (s *Server) tapeRegistry() tapeRegistrySnapshot {
	snapshot, _ := s.tapeRegistryState()
	return snapshot
}

func (s *Server) tapeRegistryState() (tapeRegistrySnapshot, bool) {
	s.proxyMu.RLock()
	defer s.proxyMu.RUnlock()
	snapshot := tapeRegistrySnapshot{generation: s.proxyGeneration}
	if s.p == nil {
		return snapshot, false
	}
	snapshot.registry = s.p.SigningSensitive()
	active, revision := snapshot.registry.State()
	snapshot.revision = revision
	return snapshot, active || s.p.SigningEnabled()
}

type tapeRunRegistry struct {
	initial tapeRegistrySnapshot
	current func() tapeRegistrySnapshot
	publish bool
}

type tapePublication struct {
	name   string
	value  map[string]any
	screen func() tapeRegistrySnapshot
	origin *signing.Sensitive
}

func publicationToolResult(name string, value map[string]any) any {
	if publication, ok := value["\x00tapePublication"].(tapePublication); ok {
		delete(value, "\x00tapePublication")
		publication.name, publication.value = name, value
		return publication
	}
	if screen, ok := value["\x00tapePublication"].(func() tapeRegistrySnapshot); ok {
		delete(value, "\x00tapePublication")
		return tapePublication{name: name, value: value, screen: screen}
	}
	return toolResult(name, value)
}

func (p tapePublication) MarshalJSON() ([]byte, error) {
	name := p.name
	if name == "" {
		name = "tape_run"
	}
	before := p.screen()
	data, err := json.Marshal(toolResult(name, p.value))
	// If coverage changed while encoding, discard those bytes and rebuild the screened reply.
	if err == nil && p.screen() != before {
		return json.Marshal(toolResult(name, p.value))
	}
	return data, err
}

func (s *Server) prepareTapeRun(raw []byte, publication ...bool) (jobRun, map[string]any, *paramError) {
	var a struct {
		TapePath  *string `json:"tape_path"`
		TapeYAML  *string `json:"tape_yaml"`
		Target    string  `json:"target"`
		TimeoutMS int     `json:"timeout_ms"`
	}
	if json.Unmarshal(raw, &a) != nil {
		return nil, nil, malformedArgs()
	}
	if (a.TapePath == nil) == (a.TapeYAML == nil) {
		return nil, nil, tapeChoiceError()
	}
	var t tape.Tape
	var err error
	var name string
	if a.TapePath != nil {
		name = *a.TapePath
		var data []byte
		data, err = s.readTapeBytes(name)
		if err != nil {
			return nil, fail("INVALID_TAPE", tapeFileDiagnostic(err)), nil
		}
		t, err = tape.Decode(bytes.NewReader(data))
	} else {
		t, err = tape.Decode(strings.NewReader(*a.TapeYAML))
		name = t.Name
	}
	if err != nil {
		message := tape.DecoderDiagnostic(err).Error()
		if strings.HasPrefix(message, "incomplete tape:") {
			message = "invalid tape: [redacted]"
		}
		return nil, fail("INVALID_TAPE", message), nil
	}
	if len(t.UpstreamAllow) > 0 {
		return nil, fail("INVALID_TAPE", "MCP tapes cannot expand the loopback egress policy"), nil
	}
	if a.TimeoutMS == 0 {
		a.TimeoutMS = 30000
	}
	initial := s.tapeRegistry()
	return func(ctx context.Context) map[string]any {
		return runTape(ctx, t, name, a.Target, time.Duration(a.TimeoutMS)*time.Millisecond, a.TapeYAML != nil,
			tapeRunRegistry{initial: initial, current: s.tapeRegistry, publish: len(publication) != 0 && publication[0]})
	}, nil, nil
}

func screenTapeLabels(result map[string]any, name string, liveRegistry, current *signing.Sensitive) {
	unsafeLabel := func(label string) bool {
		return tape.SensitiveLabel(liveRegistry, label) || current != liveRegistry && tape.SensitiveLabel(current, label)
	}
	unsafeFault := func(id string) bool {
		return proxy.UnsafeFaultLabel(liveRegistry, id) || current != liveRegistry && proxy.UnsafeFaultLabel(current, id)
	}
	if unsafeLabel(name) {
		if _, ok := result["tape"]; ok {
			result["tape"] = "[redacted]"
		}
	}
	if assertions, ok := result["assertions"].([]any); ok {
		for _, assertion := range assertions {
			if item, ok := assertion.(map[string]any); ok {
				if label, ok := item["name"].(string); ok && label != "[redacted]" {
					id, faultLabel := strings.CutPrefix(label, "fault ")
					if unsafeLabel(label) || faultLabel && unsafeFault(id) {
						item["name"] = "[redacted]"
					}
				}
			}
		}
	}
	if faults, ok := result["faults_triggered"].([]any); ok {
		for _, entry := range faults {
			if item, ok := entry.(map[string]any); ok {
				if label, ok := item["rule_id"].(string); ok && label != "[redacted]" &&
					unsafeFault(label) {
					item["rule_id"] = "[redacted]"
				}
			}
		}
	}
	if target, ok := result["target"].(string); ok && target != "" && target != "demo" &&
		unsafeLabel(target) {
		result["target"] = "[redacted]"
	}
}

func runTape(ctx context.Context, t tape.Tape, name, override string, timeout time.Duration, _ bool, live ...tapeRunRegistry) map[string]any {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()
	var coverage tapeRunRegistry
	if len(live) != 0 {
		coverage = live[0]
	}
	results, report, err := tape.RunWithScreenedAssertions(ctx, t, override, coverage.initial.registry)
	screen := func(result map[string]any) tapeRegistrySnapshot {
		current := coverage.initial
		if coverage.current != nil {
			current = coverage.current()
		}
		if current != coverage.initial {
			report.OmitAssertionPreviews(results)
		}
		screenTapeLabels(result, name, coverage.initial.registry, current.registry)
		return current
	}
	envelope := execrun.Envelope{FaultsTriggered: []any{}}
	envelope.SetAppliedFaults(report.AppliedFaults)
	envelope.ScreenSigningOutput(report.SigningSensitive())
	addDiagnostics := func(result map[string]any) map[string]any {
		if len(envelope.SigningSecretMissing) != 0 {
			result["signing_secret_missing"] = envelope.SigningSecretMissing
		}
		if len(report.FrameErrors) != 0 {
			result["frame_errors"] = report.FrameErrors
		}
		if report.FrameErrorsOmitted != 0 {
			result["frame_errors_omitted"] = report.FrameErrorsOmitted
		}
		screen(result)
		if coverage.publish {
			result["\x00tapePublication"] = func() tapeRegistrySnapshot { return screen(result) }
		}
		return result
	}
	if ctx.Err() != nil || err != nil {
		code, message := "INVALID_TAPE", "tape run failed"
		if ctx.Err() != nil {
			code, message = "TIMEOUT", ctx.Err().Error()
		}
		result := fail(code, message)
		if len(envelope.FaultsTriggered) != 0 {
			result["faults_triggered"] = envelope.FaultsTriggered
		}
		return addDiagnostics(result)
	}
	assertions := make([]any, 0, len(results))
	failed := 0
	for _, r := range results {
		ok := len(r.Failures) == 0
		if !ok {
			failed++
		}
		failures := r.Failures
		if failures == nil {
			failures = []string{}
		}
		label := r.Name
		if tape.SensitiveLabel(report.SigningSensitive(), label) {
			label = "[redacted]"
		}
		assertions = append(assertions, map[string]any{"name": label, "passed": ok, "failures": failures})
	}
	code := 0
	if failed > 0 {
		code = 1
	}
	target := t.Target
	if override != "" {
		target = override
	}
	publicTarget := execrun.NewEnvelope("test", "", target).Target
	var screenedTarget any
	if publicTarget != nil {
		screenedTarget = *publicTarget
		if *publicTarget != "" && *publicTarget != "demo" && tape.SensitiveLabel(report.SigningSensitive(), *publicTarget) {
			screenedTarget = "[redacted]"
		}
	}
	if tape.SensitiveLabel(report.SigningSensitive(), name) {
		name = "[redacted]"
	}
	return addDiagnostics(map[string]any{
		"schema_version": 2, "command": "test", "ok": code == 0, "exit_code": code,
		"tape": name, "target": screenedTarget, "duration_ms": time.Since(start).Milliseconds(),
		"summary":          map[string]any{"assertions_total": len(results), "assertions_failed": failed, "assertions_passed": len(results) - failed, "requests_total": report.RequestsTotal, "faults_triggered": envelope.Summary.FaultsTriggered},
		"faults_triggered": envelope.FaultsTriggered, "assertions": assertions, "error": nil,
	})
}
