package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/hardw00t/glitchdeck/internal/execrun"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/tape"
)

func malformedArgs() *paramError {
	return &paramError{Field: "arguments", Reason: "malformed"}
}

func tapeChoiceError() *paramError {
	return &paramError{Field: "arguments", Reason: "mutually_exclusive", Fields: []string{"tape_path", "tape_yaml"}}
}

func (s *Server) prepareExec(raw []byte) (jobRun, map[string]any, *paramError) {
	var a struct {
		Command          []string `json:"command"`
		TapePath         *string  `json:"tape_path"`
		TapeYAML         *string  `json:"tape_yaml"`
		Mode             string   `json:"mode"`
		TapeOut          string   `json:"tape_out"`
		RedactSecrets    *bool    `json:"redact_secrets"`
		Cwd              string   `json:"cwd"`
		Target           string   `json:"target"`
		TLS              bool     `json:"tls"`
		TLSPassthrough   []string `json:"tls_passthrough"`
		AllowZeroTraffic bool     `json:"allow_zero_traffic"`
		Seed             *uint64  `json:"seed"`
		TimeoutSec       int      `json:"timeout_sec"`
	}
	if json.Unmarshal(raw, &a) != nil {
		return nil, nil, malformedArgs()
	}
	if (a.TapePath == nil) == (a.TapeYAML == nil) {
		return nil, nil, tapeChoiceError()
	}
	if a.Mode == "record" && a.TapeOut == "" {
		return nil, nil, &paramError{Field: "arguments.tape_out", Reason: "required"}
	}
	if a.Mode != "record" && (a.TapeOut != "" || a.RedactSecrets != nil && *a.RedactSecrets) {
		field := "arguments.tape_out"
		if a.TapeOut == "" {
			field = "arguments.redact_secrets"
		}
		return nil, nil, &paramError{Field: field, Reason: "invalid_value"}
	}
	if a.TapeOut != "" {
		if filepath.IsAbs(a.TapeOut) {
			// Rel cleans the input, so reject traversal and invalid final names first.
			_, name := filepath.Split(a.TapeOut)
			if name == "" || name == "." {
				return nil, fail("INVALID_PATH", "tape_out must name a file within workdir"), nil
			}
			for part := range strings.SplitSeq(filepath.ToSlash(a.TapeOut), "/") {
				if part == ".." {
					return nil, fail("INVALID_PATH", "tape_out must not contain a parent directory component"), nil
				}
			}
			base, err := filepath.Abs(s.opts.Workdir)
			if err != nil {
				return nil, fail("INVALID_PATH", "could not resolve workdir"), nil
			}
			a.TapeOut, err = filepath.Rel(base, a.TapeOut)
			if err != nil {
				return nil, fail("INVALID_PATH", "tape_out escapes workdir"), nil
			}
		}
		if !filepath.IsLocal(a.TapeOut) || strings.ContainsRune(a.TapeOut, 0) {
			return nil, fail("INVALID_PATH", "tape_out escapes workdir"), nil
		}
	}
	for i, arg := range a.Command {
		if strings.ContainsRune(arg, 0) {
			return nil, nil, &paramError{Field: fmt.Sprintf("arguments.command[%d]", i), Reason: "invalid_value"}
		}
	}
	for i, pattern := range a.TLSPassthrough {
		if proxy.ValidatePassthrough(pattern) != nil {
			return nil, nil, &paramError{Field: fmt.Sprintf("arguments.tls_passthrough[%d]", i), Reason: "invalid_value"}
		}
	}
	dir, err := s.execDir(a.Cwd)
	if err != nil {
		return nil, fail("INVALID_PATH", err.Error()), nil
	}
	name := "<inline>"
	var t tape.Tape
	if a.TapePath == nil {
		t, err = tape.Decode(strings.NewReader(*a.TapeYAML))
	} else {
		name = *a.TapePath
		if !filepath.IsLocal(name) || strings.ContainsRune(name, 0) {
			return nil, fail("INVALID_PATH", "tape_path escapes workdir"), nil
		}
		if a.Mode == "" {
			data, readErr := s.readTapeBytes(name)
			if readErr != nil {
				return nil, fail("INVALID_PATH", "tape_path must name a readable regular file of at most 1 MiB within workdir"), nil
			}
			t, err = tape.Decode(bytes.NewReader(data))
		} else {
			f, openErr := s.openTapeFile(name, 0)
			if openErr != nil {
				return nil, fail("INVALID_PATH", "tape_path must name a readable regular file within workdir"), nil
			}
			t, err = tape.Decode(f)
			f.Close()
		}
	}
	if err != nil {
		if a.Mode != "" && a.TapePath != nil {
			return nil, fail("TAPE_INVALID", "tape failed validation; use glitchdeck validate for details"), nil
		}
		return nil, fail("TAPE_INVALID", "tape failed validation; use tape_validate for details"), nil
	}
	if a.Mode != "replay" {
		serverAllow := make(map[string]struct{})
		for _, entries := range s.opts.UpstreamAllow {
			for item := range strings.SplitSeq(entries, ",") {
				serverAllow[strings.ToLower(strings.TrimSpace(item))] = struct{}{}
			}
		}
		for i, entry := range t.UpstreamAllow {
			if _, ok := serverAllow[strings.ToLower(strings.TrimSpace(entry))]; !ok {
				return nil, fail("EGRESS_POLICY", fmt.Sprintf("tape upstream_allow entry %d is not permitted by the server --upstream-allow policy", i+1)), nil
			}
		}
	}
	if a.Mode != "record" {
		t.UpstreamAllow = nil
	}
	if a.Target == "" {
		a.Target = t.Target
	}
	requireAllow := false
	if a.Mode != "replay" && a.Target != "" && a.Target != "demo" {
		target, err := proxy.ParseExplicitTarget(a.Target)
		if err != nil {
			return nil, fail("TARGET_INVALID", err.Error()), nil
		}
		if !proxy.UpstreamAllowed(target, s.opts.UpstreamAllow) {
			return nil, fail("EGRESS_POLICY", "target host is not permitted by the server --upstream-allow policy"), nil
		}
		requireAllow = !proxy.UpstreamAllowed(target, nil)
	}
	if a.TimeoutSec == 0 {
		a.TimeoutSec = 30
	}
	o := execrun.Options{
		Command: a.Command, TapePath: name, Dir: dir, Target: a.Target, Listen: "127.0.0.1:0",
		Mode: a.Mode, TapeOut: a.TapeOut, RedactSecrets: a.RedactSecrets,
		Timeout: time.Duration(a.TimeoutSec) * time.Second, Grace: execGrace, JSON: true, DetachStdio: true, TailBytes: 64 << 10,
		UpstreamAllow: s.opts.UpstreamAllow, RequireUpstreamAllow: requireAllow, TLS: a.TLS,
		TLSPassthrough: a.TLSPassthrough, AllowZeroTraffic: a.AllowZeroTraffic, Seed: a.Seed,
	}
	initial := s.tapeRegistry()
	return func(ctx context.Context) map[string]any {
		if o.Mode == "record" {
			root, err := os.OpenRoot(filepath.Clean(s.opts.Workdir))
			if err != nil {
				return fail("INVALID_PATH", "could not open workdir")
			}
			defer root.Close()
			destination, err := execrun.OpenDestinationIn(root, o.TapeOut)
			if err != nil {
				return fail("INVALID_PATH", "tape_out must name a file in an existing directory within workdir")
			}
			defer destination.Close()
			o.TapeDestination = destination
			o.OmitRecordAllow = true
			o.RecordSigningGuard = func(doc tape.Tape, redact bool) (func([]byte, func() error) (bool, error), error) {
				return s.guardExecRecording(initial.registry, doc, redact)
			}
			// The standard HTTP transport can log raw unsolicited response bytes.
			logger := log.Default()
			previous := logger.Writer()
			logger.SetOutput(io.Discard)
			defer logger.SetOutput(previous)
		}
		envelope := execrun.Run(ctx, t, o)
		result := execResult(envelope)
		screen := func() tapeRegistrySnapshot {
			current := s.tapeRegistry()
			envelope.ScreenSigningOutput(current.registry)
			registries := []*signing.Sensitive{current.registry}
			if initial.registry != current.registry {
				envelope.ScreenSigningOutput(initial.registry)
				registries = append(registries, initial.registry)
			}
			safe := execResult(envelope)
			if (current.registry.Active() || initial.registry.Active()) && execReplyContainsSigningMaterial(safe, registries...) {
				safe = map[string]any{"ok": envelope.OK, "exit_code": envelope.ExitCode}
				if envelope.Error != nil {
					safe["error"] = map[string]string{"code": "EXEC_RUN_FAILED", "message": "exec run failed"}
				}
			}
			for key := range result {
				if key != "\x00tapePublication" {
					delete(result, key)
				}
			}
			for key, value := range safe {
				result[key] = value
			}
			return current
		}
		screen()
		result["\x00tapePublication"] = tapePublication{screen: screen, origin: initial.registry}
		return result
	}, nil, nil
}

func (s *Server) guardExecRecording(origin *signing.Sensitive, doc tape.Tape, redact bool) (func([]byte, func() error) (bool, error), error) {
	current := s.tapeRegistry()
	_, originRevision := origin.State()
	for _, registry := range []*signing.Sensitive{origin, current.registry} {
		if registry.Active() {
			if _, err := tape.PrepareExport(doc.WithAdditionalSigningProtection(registry), redact); err != nil {
				return nil, err
			}
		}
		if origin == current.registry {
			break
		}
	}
	return func(encoded []byte, commit func() error) (bool, error) {
		if origin != nil || current.registry != nil {
			text := string(encoded)
			// Match before acquiring the fences to avoid nested registry read locks.
			// A changed revision invalidates the check and prevents the write.
			if origin != nil && origin.Matches(text) ||
				current.registry != nil && current.registry != origin && current.registry.Matches(text) {
				return false, &tape.ExportBlockedError{Kind: "signing_material", Field: "$"}
			}
		}
		if origin == nil || origin == current.registry {
			return s.withTapeRegistry(current, commit)
		}
		var published bool
		_, err := origin.WithRevision(originRevision, func() error {
			var err error
			published, err = s.withTapeRegistry(current, commit)
			return err
		})
		return published, err
	}, nil
}

func execReplyContainsSigningMaterial(reply map[string]any, registries ...*signing.Sensitive) bool {
	data, err := json.Marshal(reply)
	if err != nil {
		return true
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	for {
		token, err := decoder.Token()
		if err != nil {
			return err != io.EOF
		}
		switch value := token.(type) {
		case string:
			for _, registry := range registries {
				if registry != nil && tape.SensitiveError(registry, value) {
					return true
				}
			}
		case json.Number:
			for _, registry := range registries {
				if registry != nil && registry.Matches(string(value)) {
					return true
				}
			}
		}
	}
}

func execResult(e execrun.Envelope) map[string]any {
	if problem, ok := e.Error.(map[string]string); ok {
		// Process startup and proxy errors can contain absolute paths or environment values.
		message := "exec_run failed"
		switch problem["code"] {
		case "EXEC_SPAWN_FAILED":
			message = "could not start command"
		case "TIMEOUT":
			message = "command exceeded its timeout"
		case "LEAKED_PIDS":
			message = "child processes remain"
		case "EXPORT_BLOCKED", "egress_denied_only":
			message = problem["message"]
		}
		e.Error = map[string]string{"code": problem["code"], "message": message}
	}
	x := e.Exec
	if x == nil {
		x = &execrun.Exec{}
	}
	result := map[string]any{
		"schema_version": e.SchemaVersion, "command": e.Command, "ok": e.OK, "exit_code": e.ExitCode,
		"tape": e.Tape, "duration_ms": e.DurationMS, "summary": e.Summary,
		"faults_triggered": e.FaultsTriggered, "assertions": e.Assertions, "diff": e.Diff, "error": e.Error,
		"exec": e.Exec, "child_exit": x.ExitCode, "timed_out": x.TimedOut, "traffic": x.Traffic,
		"stdout": x.StdoutTail, "stdout_bytes": x.StdoutBytes, "stdout_truncated": x.StdoutTruncated,
		"stderr": x.StderrTail, "stderr_bytes": x.StderrBytes, "stderr_truncated": x.StderrTruncated,
		"leaked_pids": append([]int{}, x.LeakedPIDs...), "warnings": append([]string{}, x.Warnings...),
	}
	if len(e.SigningSecretMissing) != 0 {
		result["signing_secret_missing"] = e.SigningSecretMissing
	}
	if e.Target != nil {
		result["target"] = *e.Target
	}
	if len(e.FrameErrors) != 0 {
		result["frame_errors"] = e.FrameErrors
	}
	if e.FrameErrorsOmitted != 0 {
		result["frame_errors_omitted"] = e.FrameErrorsOmitted
	}
	return result
}

func (s *Server) execDir(p string) (string, error) {
	if p == "" {
		p = "."
	}
	escape := errors.New("cwd escapes workdir")
	notDir := errors.New("cwd is not a directory")
	if !filepath.IsLocal(p) || strings.ContainsRune(p, 0) {
		return "", escape
	}
	base, err := filepath.Abs(s.opts.Workdir)
	if err != nil {
		return "", notDir
	}
	base, err = filepath.EvalSymlinks(base)
	if err != nil {
		return "", notDir
	}
	dir, err := filepath.EvalSymlinks(filepath.Join(base, p))
	if err != nil {
		return "", notDir
	}
	rel, err := filepath.Rel(base, dir)
	if err != nil || !filepath.IsLocal(rel) {
		return "", escape
	}
	if stat, err := os.Lstat(dir); err != nil || !stat.IsDir() {
		return "", notDir
	}
	return dir, nil
}
