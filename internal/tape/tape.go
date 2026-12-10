package tape

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"net/url"
	"os"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/hardw00t/glitchdeck/internal/demo"
	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/sse"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
	"github.com/hardw00t/glitchdeck/internal/tlsmitm"
	"github.com/hardw00t/glitchdeck/internal/wsframe"
	"gopkg.in/yaml.v3"
)

type Tape struct {
	Version          int            `yaml:"version" json:"version"`
	Name             string         `yaml:"name" json:"name"`
	Seed             uint64         `yaml:"seed" json:"seed"`
	StartSeq         uint64         `yaml:"start_seq,omitempty" json:"start_seq,omitempty"`
	Target           string         `yaml:"target" json:"target"`
	Rules            []fault.Rule   `yaml:"rules" json:"rules"`
	Script           []Step         `yaml:"script" json:"script"`
	Incomplete       bool           `yaml:"incomplete,omitempty" json:"incomplete,omitempty"`
	IncompleteReason string         `yaml:"incomplete_reason,omitempty" json:"incomplete_reason,omitempty"`
	Truncated        bool           `yaml:"truncated,omitempty" json:"truncated,omitempty"`
	DroppedEntries   int            `yaml:"dropped_entries,omitempty" json:"dropped_entries,omitempty"`
	OmittedBodyBytes int            `yaml:"omitted_body_bytes,omitempty" json:"omitted_body_bytes,omitempty"`
	ConfigChanges    []ConfigChange `yaml:"config_changes,omitempty" json:"config_changes,omitempty"`
	Assertions       []Assertion    `yaml:"assertions" json:"assertions"`
	TLSMITM          bool           `yaml:"tls_mitm,omitempty" json:"tls_mitm,omitempty"`
	UpstreamAllow    []string       `yaml:"upstream_allow,omitempty" json:"upstream_allow,omitempty"`
	TLSPassthrough   []string       `yaml:"tls_passthrough,omitempty" json:"tls_passthrough,omitempty"`
	Cassettes        []Cassette     `yaml:"cassettes,omitempty" json:"cassettes,omitempty"`
	IgnoreJSONPaths  []string       `yaml:"ignore_json_paths,omitempty" json:"ignore_json_paths,omitempty"`
	Redacted         bool           `yaml:"redacted,omitempty" json:"redacted,omitempty"`
	Expect           Expect         `yaml:"expect,omitempty" json:"expect,omitempty"`

	// Only PrepareExport can authorize a marker for its in-memory result.
	exportGeneratedMarkers   bool
	signingSensitive         *signing.Sensitive
	unprotectedClippedBodies bool
}
type ConfigChange struct {
	BeforeSeq uint64       `yaml:"before_seq" json:"before_seq"`
	AtMS      *int64       `yaml:"at_ms,omitempty" json:"at_ms,omitempty"`
	Seed      uint64       `yaml:"seed" json:"seed"`
	Rules     []fault.Rule `yaml:"rules" json:"rules"`
}

// ScheduledRules returns the rule sets that can replace the initial config.
func (t Tape) ScheduledRules() [][]fault.Rule {
	rules := make([][]fault.Rule, len(t.ConfigChanges))
	for i, change := range t.ConfigChanges {
		rules[i] = change.Rules
	}
	return rules
}

type Step struct {
	Name    string  `yaml:"name" json:"name"`
	Seq     uint64  `yaml:"seq,omitempty" json:"seq,omitempty"`
	HTTP    *HTTP   `yaml:"http,omitempty" json:"http,omitempty"`
	WS      *WS     `yaml:"ws,omitempty" json:"ws,omitempty"`
	SleepMS int     `yaml:"sleep_ms,omitempty" json:"sleep_ms,omitempty"`
	AtMS    int64   `yaml:"at_ms,omitempty" json:"at_ms,omitempty"`
	Stream  *Stream `yaml:"stream,omitempty" json:"stream,omitempty"`
	GRPC    *GRPC   `yaml:"grpc,omitempty" json:"grpc,omitempty"`
}
type HTTP struct {
	Method              string            `yaml:"method" json:"method"`
	Path                string            `yaml:"path" json:"path"`
	Headers             map[string]string `yaml:"headers,omitempty" json:"headers,omitempty"`
	Body                string            `yaml:"body,omitempty" json:"body,omitempty"`
	URL                 string            `yaml:"url,omitempty" json:"url,omitempty"`
	Proto               string            `yaml:"proto,omitempty" json:"proto,omitempty"`
	Signing             *signing.Config   `yaml:"signing,omitempty" json:"signing,omitempty"`
	UnscannableEncoding bool              `yaml:"-" json:"-"`
}
type WS struct {
	Path      string   `yaml:"path" json:"path"`
	Frames    int      `yaml:"frames,omitempty" json:"frames,omitempty"`
	TimeoutMS int      `yaml:"timeout_ms,omitempty" json:"timeout_ms,omitempty"`
	Messages  []string `yaml:"messages,omitempty" json:"messages,omitempty"`
}
type Assertion struct {
	Name             string         `yaml:"name" json:"name"`
	HTTPGet          string         `yaml:"http_get" json:"http_get"`
	ExpectStatus     int            `yaml:"expect_status,omitempty" json:"expect_status,omitempty"`
	JSONEq           map[string]any `yaml:"json_eq,omitempty" json:"json_eq,omitempty"`
	MaxLatencyMS     int            `yaml:"max_latency_ms,omitempty" json:"max_latency_ms,omitempty"`
	Direct           bool           `yaml:"direct,omitempty" json:"direct,omitempty"`
	StreamStep       string         `yaml:"stream_step,omitempty" json:"stream_step,omitempty"`
	ExpectSSE        *SSEExpect     `yaml:"expect_sse,omitempty" json:"expect_sse,omitempty"`
	GRPCStep         string         `yaml:"grpc_step,omitempty" json:"grpc_step,omitempty"`
	ExpectGRPCStatus *int           `yaml:"expect_grpc_status,omitempty" json:"expect_grpc_status,omitempty"`
}
type Result struct {
	Name     string   `json:"name"`
	Failures []string `json:"failures"`
}

func legacyLargeInput(raw []byte, partial bool) bool {
	data := bytes.TrimPrefix(raw, []byte("\ufeff"))
	documentStart, version, unknown, ambiguous := false, false, false, false
	for len(data) != 0 {
		line, rest, more := bytes.Cut(data, []byte("\n"))
		if partial && !more {
			break
		}
		line = bytes.TrimSuffix(line, []byte("\r"))
		if bytes.ContainsAny(line, "\r\u0085\u2028\u2029") {
			unknown = true
			break
		}
		data = rest
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		if line[0] == ' ' || line[0] == '\t' || line[0] == '-' && (len(line) == 1 || line[1] == ' ' || line[1] == '\t') {
			ambiguous = ambiguous || bytes.ContainsAny(line, "[{'\"")
			continue
		}
		if bytes.Equal(line, []byte("---")) && !documentStart && !version {
			documentStart = true
			continue
		}
		key, value, ok := bytes.Cut(line, []byte(":"))
		if !ok || len(key) == 0 {
			unknown = true
			continue
		}
		if len(key) >= 2 && (key[0] == '\'' || key[0] == '"') && key[len(key)-1] == key[0] {
			key = key[1 : len(key)-1]
		}
		if !bytes.Equal(key, []byte("version")) {
			ambiguous = ambiguous || bytes.ContainsAny(value, "[{'\"")
			unknown = true
			continue
		}
		if ambiguous {
			unknown = true
			continue
		}
		if version {
			return false
		}
		value = bytes.TrimSpace(value)
		if len(value) == 0 || (value[0] != '1' && value[0] != '2') {
			if len(value) != 0 && value[0] == '3' && (len(value) == 1 || value[1] == ' ' || value[1] == '\t' || value[1] == '#') {
				return false
			}
			unknown = true
			continue
		}
		value = bytes.TrimSpace(value[1:])
		if len(value) != 0 && value[0] != '#' {
			unknown = true
			continue
		}
		version = true
	}
	return version || partial || unknown
}

func Decode(r io.Reader) (Tape, error) {
	return decode(r, maxTapeInput, 64<<20)
}

func decode(r io.Reader, cassetteLimit, rawLimit int) (Tape, error) {
	var t Tape
	raw, err := io.ReadAll(io.LimitReader(r, int64(cassetteLimit)+1))
	if err != nil {
		return t, err
	}
	if len(raw) > cassetteLimit {
		if !legacyLargeInput(raw, true) {
			return t, fmt.Errorf("tape exceeds input limit")
		}
		rest, err := io.ReadAll(io.LimitReader(r, int64(rawLimit-len(raw))+1))
		if err != nil {
			return t, err
		}
		raw = append(raw, rest...)
		if len(raw) > rawLimit {
			return t, fmt.Errorf("tape exceeds input limit")
		}
		if !legacyLargeInput(raw, false) {
			return t, fmt.Errorf("tape exceeds input limit")
		}
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		if strings.HasPrefix(err.Error(), "yaml: unknown anchor ") {
			return t, fmt.Errorf("invalid tape YAML: undefined alias")
		}
		return t, err
	}
	if err := checkYAMLGraph(&doc); err != nil {
		return t, err
	}
	if len(doc.Content) != 0 {
		if err := checkSigning(doc.Content[0]); err != nil {
			return t, err
		}
		var version int
		if node := yamlField(doc.Content[0], "version"); node != nil {
			_ = node.Decode(&version)
		}
		if version == 3 {
			if len(raw) > cassetteLimit {
				return t, fmt.Errorf("tape exceeds input limit")
			}
			if len(yamlItems(yamlField(doc.Content[0], "cassettes"))) > maxCassettes {
				return t, fmt.Errorf("too many cassettes")
			}
		}
	}
	if len(doc.Content) != 0 {
		value := yamlField(yamlField(doc.Content[0], "expect"), "fail_on_denied_only")
		if value != nil {
			if value.Kind == yaml.AliasNode {
				value = value.Alias
			}
			if value.ShortTag() != "!!bool" {
				return t, fmt.Errorf("expect.fail_on_denied_only must be a boolean")
			}
		}
	}
	d := yaml.NewDecoder(bytes.NewReader(raw))
	d.KnownFields(true)
	if err := d.Decode(&t); err != nil {
		category := "invalid tape YAML schema"
		var typeErr *yaml.TypeError
		if errors.As(err, &typeErr) && len(typeErr.Errors) != 0 {
			if text, ok := strings.CutPrefix(typeErr.Errors[0], "line "); ok {
				number, detail, _ := strings.Cut(text, ": ")
				var key, tag string
				switch {
				case strings.HasPrefix(detail, "field "):
					if name, _, ok := strings.Cut(strings.TrimPrefix(detail, "field "), " not found in type "); ok {
						key = name
						category += " (unknown_field: unexpected field)"
					}
				case strings.HasPrefix(detail, "cannot unmarshal "):
					tag, _, _ = strings.Cut(strings.TrimPrefix(detail, "cannot unmarshal "), " ")
					if strings.HasSuffix(detail, " into uint64") {
						category += " (expected uint64)"
					}
				}
				if line, parseErr := strconv.Atoi(number); parseErr == nil && line > 0 {
					column := 0
					ambiguous := false
					var findColumn func(*yaml.Node)
					findColumn = func(node *yaml.Node) {
						if ambiguous {
							return
						}
						if node.Line == line && (key != "" && node.Kind == yaml.ScalarNode && node.Value == key ||
							tag != "" && node.Kind != yaml.DocumentNode && node.ShortTag() == tag) {
							ambiguous = column != 0
							column = node.Column
						}
						for _, child := range node.Content {
							findColumn(child)
						}
					}
					findColumn(&doc)
					if column > 0 && !ambiguous {
						return t, fmt.Errorf("%s at line %d, column %d", category, line, column)
					}
					return t, fmt.Errorf("%s at line %d", category, line)
				}
			}
		}
		return t, errors.New(category)
	}
	if len(doc.Content) != 0 {
		if err := checkDecodedSigning(doc.Content[0], t); err != nil {
			return t, err
		}
	}
	if len(raw) > cassetteLimit && t.Version == 3 {
		return t, fmt.Errorf("tape exceeds input limit")
	}
	var extra yaml.Node
	if err := d.Decode(&extra); err != io.EOF {
		return t, fmt.Errorf("multiple tape documents")
	}
	var presence struct {
		Assertions []struct {
			ExpectSSE map[string]any `yaml:"expect_sse"`
		} `yaml:"assertions"`
	}
	if err := yaml.Unmarshal(raw, &presence); err != nil {
		return t, err
	}
	for _, assertion := range presence.Assertions {
		if terminal, ok := assertion.ExpectSSE["terminal"]; ok {
			if value, ok := terminal.(string); !ok || value == "" {
				return t, fmt.Errorf("invalid terminal %q", terminal)
			}
		}
	}
	if (t.Version == 1 || t.Version == 2) && len(doc.Content) != 0 &&
		(yamlField(doc.Content[0], "cassettes") != nil || yamlField(doc.Content[0], "ignore_json_paths") != nil) {
		return t, fmt.Errorf("new keys require version: 3")
	}
	if t.Version == 1 || len(t.Expect.Faults) != 0 {
		if len(doc.Content) == 0 {
			return t, fmt.Errorf("empty tape document")
		}
		var err error
		if t.Version == 1 {
			err = v1Keys(&doc)
		} else {
			err = integerFaultBounds(&doc)
		}
		if err != nil {
			return t, err
		}
	}
	if t.Version >= 2 && len(doc.Content) != 0 {
		for i, item := range yamlItems(yamlField(doc.Content[0], "tls_passthrough")) {
			if item.Kind == yaml.AliasNode {
				item = item.Alias
			}
			if item.Kind != yaml.ScalarNode || item.Tag != "!!str" {
				return t, fmt.Errorf("tls_passthrough[%d]: expected a string", i)
			}
		}
	}
	if err := validate(t); err != nil {
		return t, err
	}
	return t, nil
}
func Encode(w io.Writer, t Tape) (err error) {
	out, err := PrepareExport(t, false)
	if err != nil {
		return err
	}
	defer func() {
		if recover() != nil {
			err = unsupportedExportValue("$")
		}
	}()
	e := yaml.NewEncoder(w)
	defer e.Close()
	return e.Encode(out)
}
func validPath(p string) bool {
	return strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "//") && !strings.ContainsAny(p, "\r\n")
}
func validCassetteHost(host string) bool {
	if host == "" {
		return true
	}
	if len(host) > 259 {
		return false
	}
	u, err := url.Parse("http://" + host)
	if err != nil || u.Host != host || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" || u.Hostname() == "" || strings.HasSuffix(host, ":") {
		return false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.Atoi(port)
		if err != nil || n < 1 || n > 65535 {
			return false
		}
	}
	name := u.Hostname()
	if strings.HasPrefix(host, "[") {
		return net.ParseIP(name) != nil && strings.Contains(name, ":")
	}
	if len(name) > 253 {
		return false
	}
	for label := range strings.SplitSeq(strings.TrimSuffix(name, "."), ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '.' || c == '_') {
			return false
		}
	}
	return true
}
func validate(t Tape) error {
	if t.Version != 1 && t.Version != 2 && t.Version != 3 {
		return fmt.Errorf("unsupported tape version %d", t.Version)
	}
	if t.Version == 1 && t.HasSigning() {
		return fmt.Errorf("signing requires version: 2 or later")
	}
	if t.Version < 3 && (len(t.Cassettes) != 0 || len(t.IgnoreJSONPaths) != 0) {
		return fmt.Errorf("new keys require version: 3")
	}
	if len(t.Cassettes) > maxCassettes {
		return fmt.Errorf("too many cassettes")
	}
	components := 0
	for _, path := range t.IgnoreJSONPaths {
		components += strings.Count(path, ".") + 1
		if components > 32768 || path == "" || strings.HasPrefix(path, ".") || strings.HasSuffix(path, ".") || strings.Contains(path, "..") {
			return fmt.Errorf("invalid ignore_json_paths")
		}
	}
	total := 0
	for i, c := range t.Cassettes {
		if !validCassetteMethod(c.Request.Method) || !strings.HasPrefix(c.Request.Path, "/") || strings.ContainsAny(c.Request.Path, "\r\n?#") || !validCassetteHost(c.Request.Host) {
			return fmt.Errorf("cassettes[%d]: invalid request", i)
		}
		if c.Request.BodySHA256 != "" {
			digest, err := hex.DecodeString(c.Request.BodySHA256)
			if err != nil || len(digest) != sha256.Size {
				return fmt.Errorf("cassettes[%d]: invalid request digest", i)
			}
		}
		if c.Response.Status < 100 || c.Response.Status > 599 {
			return fmt.Errorf("cassettes[%d]: invalid response status", i)
		}
		headers := make(map[string]struct{}, len(c.Response.Headers))
		for name := range c.Response.Headers {
			key := strings.ToLower(name)
			if _, ok := headers[key]; ok {
				return fmt.Errorf("cassettes[%d]: duplicate response header", i)
			}
			headers[key] = struct{}{}
		}
		size, err := c.Response.decodedSize()
		if err != nil || size > maxCassetteBody || size > maxDecodedAggregate-total || c.Response.Truncated {
			return fmt.Errorf("cassettes[%d]: invalid or truncated response body", i)
		}
		total += size
		if _, err := c.Response.Bytes(); err != nil {
			return fmt.Errorf("cassettes[%d]: invalid or truncated response body", i)
		}
	}
	if t.Version == 1 {
		if t.TLSMITM || len(t.UpstreamAllow) != 0 || len(t.TLSPassthrough) != 0 || t.Expect.ChildExit != nil || len(t.Expect.Faults) != 0 || t.Expect.FailOnDeniedOnly {
			return fmt.Errorf("new keys require version: 2")
		}
		if v2RuleSet(t.Rules) {
			return fmt.Errorf("new rule keys require version: 2")
		}
		for _, s := range t.Script {
			if s.Stream != nil || s.GRPC != nil || (s.HTTP != nil && (s.HTTP.URL != "" || s.HTTP.Proto != "")) {
				return fmt.Errorf("new step keys require version: 2")
			}
		}
		for _, a := range t.Assertions {
			if a.StreamStep != "" || a.GRPCStep != "" || a.ExpectSSE != nil || a.ExpectGRPCStatus != nil {
				return fmt.Errorf("new assertion keys require version: 2")
			}
		}
	}
	if t.Target != "" && t.Target != "demo" {
		if _, err := proxy.ParseExplicitTarget(t.Target); err != nil {
			return fmt.Errorf("target: %w", err)
		}
	}
	if t.DroppedEntries < 0 {
		return fmt.Errorf("dropped_entries cannot be negative")
	}
	if t.OmittedBodyBytes < 0 {
		return fmt.Errorf("omitted_body_bytes cannot be negative")
	}
	switch value := t.Expect.ChildExit.(type) {
	case nil:
	case int:
		if value < -1 {
			return fmt.Errorf("invalid child_exit")
		}
	case string:
		n, err := strconv.Atoi(value)
		if (err != nil || n < -1) && value != "any" && value != "nonzero" {
			return fmt.Errorf("invalid child_exit")
		}
	default:
		return fmt.Errorf("invalid child_exit")
	}
	for _, entry := range t.UpstreamAllow {
		for item := range strings.SplitSeq(entry, ",") {
			if strings.EqualFold(strings.TrimSpace(item), "any") {
				return fmt.Errorf("upstream_allow cannot contain any")
			}
		}
	}
	for i, pattern := range t.TLSPassthrough {
		if err := proxy.ValidatePassthrough(pattern); err != nil {
			return fmt.Errorf("tls_passthrough[%d]: %w", i, err)
		}
	}
	if t.Incomplete || t.Version == 3 && t.Truncated {
		return errIncompleteTape
	}
	if t.StartSeq == math.MaxUint64 {
		return fmt.Errorf("invalid start sequence")
	}
	lastChange := t.StartSeq
	for _, c := range t.ConfigChanges {
		if c.BeforeSeq < lastChange || c.BeforeSeq == 0 || (c.AtMS != nil && (*c.AtMS < 0 || *c.AtMS > math.MaxInt64/int64(time.Millisecond))) {
			return fmt.Errorf("invalid configuration timeline")
		}
		if t.Version == 1 && v2RuleSet(c.Rules) {
			return fmt.Errorf("new rule keys require version: 2")
		}
		if err := fault.Validate(fault.Config{Seed: c.Seed, Rules: c.Rules}); err != nil {
			return err
		}
		lastChange = c.BeforeSeq
	}
	seq := t.StartSeq
	if err := fault.Validate(fault.Config{Seed: t.Seed, Rules: t.Rules}); err != nil {
		return err
	}
	var terminals []string
	for _, rule := range t.Rules {
		terminals = append(terminals, fault.Strings(rule.Fault.Params, "done_events")...)
	}
	for _, change := range t.ConfigChanges {
		for _, rule := range change.Rules {
			terminals = append(terminals, fault.Strings(rule.Fault.Params, "done_events")...)
		}
	}
	if len(t.Expect.Faults) != 0 {
		ids := make(map[string]struct{}, len(t.Rules))
		for _, rule := range t.Rules {
			ids[rule.ID] = struct{}{}
		}
		for _, change := range t.ConfigChanges {
			for _, rule := range change.Rules {
				ids[rule.ID] = struct{}{}
			}
		}
		for _, want := range t.Expect.Faults {
			if _, ok := ids[want.Rule]; !ok {
				return fmt.Errorf("expect.faults references unknown rule %q", want.Rule)
			}
			if want.MinApplied != nil && want.MaxApplied != nil && *want.MinApplied > *want.MaxApplied {
				return fmt.Errorf("expect.faults rule %q: min_applied exceeds max_applied", want.Rule)
			}
		}
	}
	for _, s := range t.Script {
		n := 0
		if s.AtMS < 0 {
			return fmt.Errorf("invalid step offset")
		}
		if s.AtMS > math.MaxInt64/int64(time.Millisecond) {
			return fmt.Errorf("invalid step offset")
		}
		if s.HTTP != nil || s.WS != nil || s.Stream != nil || s.GRPC != nil {
			if s.Seq != 0 {
				if s.Seq <= seq {
					return fmt.Errorf("invalid step sequence")
				}
				seq = s.Seq
			} else {
				if seq == math.MaxUint64 {
					return fmt.Errorf("sequence overflow")
				}
				seq++
			}
		} else if s.Seq != 0 {
			return fmt.Errorf("sequence on non-request step")
		}
		if s.HTTP != nil {
			n++
			if err := s.HTTP.validateSigning(); err != nil {
				return err
			}
			if !validPath(s.HTTP.Path) && s.HTTP.URL == "" {
				return fmt.Errorf("invalid HTTP path")
			}
			if s.HTTP.Proto != "" && s.HTTP.Proto != "h1" && s.HTTP.Proto != "h2c" && s.HTTP.Proto != "h2" {
				return fmt.Errorf("invalid HTTP protocol")
			}
			if err := validateStepProtocol(s.HTTP.URL, s.HTTP.Proto); err != nil {
				return err
			}
		}
		if s.WS != nil {
			n++
			if !validPath(s.WS.Path) || s.WS.Frames < 0 || s.WS.TimeoutMS < 0 {
				return fmt.Errorf("invalid WS step")
			}
			if int64(s.WS.TimeoutMS) > math.MaxInt64/int64(time.Millisecond) {
				return fmt.Errorf("invalid WS timeout")
			}
		}
		if s.Stream != nil {
			n++
			if (!validPath(s.Stream.Path) && s.Stream.URL == "") || s.Stream.IdleTimeoutMS < 0 || s.Stream.MaxMS < 0 {
				return fmt.Errorf("invalid stream step")
			}
			if err := validateStepProtocol(s.Stream.URL, s.Stream.Proto); err != nil {
				return err
			}
		}
		if s.GRPC != nil {
			n++
			if (!validPath(s.GRPC.Path) && s.GRPC.URL == "") || s.GRPC.TimeoutMS < 0 {
				return fmt.Errorf("invalid grpc step")
			}
			if s.GRPC.Proto != "" && s.GRPC.Proto != "h2c" && s.GRPC.Proto != "h2" {
				return fmt.Errorf("invalid grpc protocol")
			}
			if err := validateStepProtocol(s.GRPC.URL, s.GRPC.Proto); err != nil {
				return err
			}
		}
		if s.SleepMS != 0 {
			n++
			if s.SleepMS < 0 || int64(s.SleepMS) > math.MaxInt64/int64(time.Millisecond) {
				return fmt.Errorf("invalid sleep")
			}
		}
		if n != 1 {
			return fmt.Errorf("step %q must have exactly one action", s.Name)
		}
	}
	for _, c := range t.ConfigChanges {
		if c.AtMS == nil && c.BeforeSeq > seq && c.BeforeSeq-seq > 1 {
			return fmt.Errorf("configuration change beyond final sequence")
		}
	}
	for _, a := range t.Assertions {
		if a.HTTPGet != "" && !a.Direct {
			if seq == math.MaxUint64 {
				return fmt.Errorf("sequence overflow")
			}
			seq++
		}
		kinds := 0
		if a.HTTPGet != "" {
			kinds++
		}
		if a.StreamStep != "" {
			kinds++
		}
		if a.GRPCStep != "" {
			kinds++
		}
		if kinds != 1 || (a.HTTPGet != "" && !validPath(a.HTTPGet)) || a.MaxLatencyMS < 0 {
			return fmt.Errorf("invalid assertion %q", a.Name)
		}
		if a.ExpectGRPCStatus != nil && *a.ExpectGRPCStatus < 0 || a.ExpectStatus < 0 {
			return fmt.Errorf("assertion %q has a negative expected status", a.Name)
		}
		if x := a.ExpectSSE; x != nil {
			if x.Terminal != "" && a.StreamStep == "" {
				return fmt.Errorf("assertion %q: terminal requires stream_step", a.Name)
			}
			if x.Terminal != "" && !sse.IsTerminalKind(x.Terminal) && !slices.Contains(terminals, x.Terminal) {
				return fmt.Errorf("assertion %q: invalid terminal %q", a.Name, x.Terminal)
			}
			if x.MinEvents != nil && *x.MinEvents < 0 || x.MaxEvents != nil && *x.MaxEvents < 0 ||
				x.MaxGapMS != nil && *x.MaxGapMS < 0 {
				return fmt.Errorf("assertion %q: min_events, max_events and max_gap_ms cannot be negative", a.Name)
			}
			if x.MinEvents != nil && x.MaxEvents != nil && *x.MinEvents > *x.MaxEvents {
				return fmt.Errorf("assertion %q: min_events exceeds max_events", a.Name)
			}
		}
	}
	return nil
}

func v2RuleSet(rules []fault.Rule) bool {
	for _, r := range rules {
		if r.Match.Host != "" || r.Match.Scheme != "" || r.Match.Proto != "" || r.Fault.Type == "sse-glitch" || r.Fault.Type == "h2-glitch" || r.Fault.Type == "grpc-glitch" {
			return true
		}
	}
	return false
}

type redactedRunError struct{ error }

func (redactedRunError) Error() string   { return "REDACTED" }
func (e redactedRunError) Unwrap() error { return e.error }

// ScreenAssertionName redacts labels unsafe to publish in assertion results.
func ScreenAssertionName(name string) string {
	if !utf8.ValidString(name) || signing.MatchesCredential(name) || proxy.UnsafeFaultLabel(nil, name) {
		return "[redacted]"
	}
	return name
}

func Run(ctx context.Context, t Tape, targetOverride string) ([]Result, error) {
	results, _, err := RunWithReport(ctx, t, targetOverride)
	return results, err
}

type RunReport struct {
	RequestsTotal      uint64
	Rules              map[string]proxy.RuleStats
	AppliedFaults      []proxy.AppliedFault
	FrameErrors        []proxy.FrameErrorEntry
	FrameErrorsOmitted uint64
	CassetteError      error
	signingSensitive   *signing.Sensitive
	assertionPreviews  []struct{ result, start, end int }
}

func (r RunReport) SigningSensitive() *signing.Sensitive {
	return r.signingSensitive
}

// OmitAssertionPreviews preserves failure counts when a screening registry changes.
func (r RunReport) OmitAssertionPreviews(results []Result) {
	for _, pos := range r.assertionPreviews {
		if pos.result >= len(results) {
			continue
		}
		for j := pos.start; j < pos.end; j++ {
			results[pos.result].Failures[j] = "assertion mismatch (values omitted)"
		}
	}
}

func RunWithReport(ctx context.Context, t Tape, targetOverride string) ([]Result, RunReport, error) {
	return RunWithOptions(ctx, t, targetOverride, "")
}

// RunWithScreenedAssertions also screens mismatch values against recognized credentials and the live proxy.
func RunWithScreenedAssertions(ctx context.Context, t Tape, targetOverride string, live ...*signing.Sensitive) ([]Result, RunReport, error) {
	return runWithMode(ctx, t, targetOverride, "", false, false, true, live...)
}

func RunWithOptions(ctx context.Context, t Tape, targetOverride, caDir string) ([]Result, RunReport, error) {
	return RunWithTLS(ctx, t, targetOverride, caDir, false)
}

func RunWithTLS(ctx context.Context, t Tape, targetOverride, caDir string, tlsOverride bool) ([]Result, RunReport, error) {
	return runWithMode(ctx, t, targetOverride, caDir, tlsOverride, false, false)
}

func RunReplay(ctx context.Context, t Tape, targetOverride, caDir string, tlsOverride bool) ([]Result, RunReport, error) {
	return runWithMode(ctx, t, targetOverride, caDir, tlsOverride, true, false)
}

func runWithMode(ctx context.Context, t Tape, targetOverride, caDir string, tlsOverride, replay, screenCredentials bool, live ...*signing.Sensitive) ([]Result, RunReport, error) {
	if err := validate(t); err != nil {
		return nil, RunReport{}, err
	}
	t.TLSMITM = t.TLSMITM || tlsOverride
	var report RunReport
	results, err := run(ctx, t, targetOverride, caDir, &report, replay, screenCredentials, live...)
	return results, report, err
}

func run(ctx context.Context, t Tape, targetOverride, caDir string, report *RunReport, replay, screenCredentials bool, live ...*signing.Sensitive) (results []Result, runErr error) {
	var liveRegistry *signing.Sensitive
	if len(live) != 0 {
		liveRegistry = live[0]
	}
	if err := t.CheckSigningDebug(); err != nil {
		return nil, err
	}
	if replay && t.Version == 3 && len(t.Cassettes) == 0 {
		return nil, &proxy.CassetteError{Kind: "cassette_miss"}
	}
	target := t.Target
	if targetOverride != "" {
		target = targetOverride
	}
	var ca *tlsmitm.CA
	var upstreamRoots *x509.CertPool
	var roots *x509.CertPool
	var demoTLS string
	if t.TLSMITM {
		var err error
		if caDir == "" {
			ca, err = tlsmitm.Ephemeral()
		} else {
			ca, err = (tlsmitm.Store{Dir: caDir}).Load()
		}
		if err != nil {
			return nil, err
		}
		roots = x509.NewCertPool()
		if len(t.TLSPassthrough) != 0 {
			if systemRoots, err := x509.SystemCertPool(); err == nil && systemRoots != nil {
				roots = systemRoots
			}
		}
		roots.AddCert(ca.Cert)
	}
	var app, secure *httptest.Server
	var demoProxy *proxy.Proxy
	isDemo := !replay && target == "demo"
	if replay && target == "demo" && ca != nil {
		demoTLS = "https://localhost"
	}
	if isDemo {
		handler := demo.NewWithSigning(func() *signing.Sensitive { return demoProxy.SigningSensitive() })
		app = httptest.NewUnstartedServer(handler)
		app.Config.Protocols = demo.Protocols()
		defer app.Close()
		target = "http://" + app.Listener.Addr().String()
		if ca != nil {
			upstreamRoots, _ = x509.SystemCertPool()
			if upstreamRoots == nil {
				upstreamRoots = x509.NewCertPool()
			}
			upstreamRoots.AddCert(ca.Cert)
			cert, err := tlsmitm.NewMinter(ca, 1, time.Hour).For("localhost")
			if err != nil {
				return nil, err
			}
			secure = httptest.NewUnstartedServer(handler)
			secure.TLS = &tls.Config{Certificates: []tls.Certificate{*cert}, NextProtos: []string{"h2", "http/1.1"}}
			secure.Config.Protocols = demo.Protocols()
			secure.Config.Protocols.SetHTTP2(true)
			defer secure.Close()
			demoTLS = "https://" + secure.Listener.Addr().String()
		}
	}
	for _, a := range t.Assertions {
		if replay && a.Direct {
			return nil, fmt.Errorf("direct assertions are not available in replay mode")
		}
		if a.Direct && (!isDemo || a.HTTPGet != "/api/state") {
			return nil, fmt.Errorf("direct assertions require demo /api/state")
		}
	}
	var u *url.URL
	if replay {
		if target == "demo" {
			target = "http://127.0.0.1"
		}
		if target != "" {
			var err error
			u, err = proxy.ParseExplicitTarget(target)
			if err != nil {
				return nil, err
			}
		}
	} else {
		var err error
		u, err = proxy.ParseTarget(target)
		if err != nil && len(t.UpstreamAllow) != 0 {
			u, err = proxy.ParseExplicitTarget(target)
		}
		if err != nil {
			return nil, err
		}
	}
	p := proxy.New(u, fault.Config{Seed: t.Seed, Rules: t.Rules}, telemetry.New())
	if report != nil {
		report.signingSensitive = p.SigningSensitive()
	}
	demoProxy = p
	if app != nil {
		app.Start()
	}
	if secure != nil {
		secure.StartTLS()
	}
	var frameErrors proxy.FrameErrorLog
	var clippedDiagnostics [][2]int
	var previewRegistry *signing.Sensitive
	var previewRevision uint64
	faultResultsAt := -1
	defer func() {
		p.Close()
		_ = p.Wait(context.Background())
		report.Rules = p.Stats()
		report.RequestsTotal = p.RequestsTotal()
		report.AppliedFaults = p.AppliedFaults()
		report.FrameErrors, report.FrameErrorsOmitted = frameErrors.Snapshot()
		if t.Expect.FailOnDeniedOnly {
			if stats := p.TrafficStats(); stats.DeniedOnly() {
				message := "all intercepted requests were egress denied (hosts: " + strings.Join(stats.EgressDeniedHosts, ", ") + ")"
				if runErr != nil {
					runErr = fmt.Errorf("%w; %s", runErr, message)
				} else {
					results = append(results, Result{Name: "egress_denied_only", Failures: []string{message}})
				}
			}
		}
		if replay {
			if err := p.CassetteFailure(); err != nil {
				report.CassetteError = err
				if runErr == nil {
					runErr = err
				}
			}
		}
		sensitive := p.SigningSensitive()
		active := sensitive.Active()
		if _, finalRevision := sensitive.State(); previewRegistry != sensitive || finalRevision != previewRevision {
			report.OmitAssertionPreviews(results)
		}
		if active {
			screenReportFaults(report, sensitive)
			if runErr != nil && sensitive.Matches(runErr.Error()) {
				runErr = redactedRunError{runErr}
			}
			for _, pos := range clippedDiagnostics {
				if pos[0] < len(results) {
					results[pos[0]].Failures[pos[1]] = "REDACTED"
				}
			}
		}
		for i := range results {
			r := &results[i]
			if faultResultsAt >= 0 && i >= faultResultsAt && i-faultResultsAt < len(t.Expect.Faults) {
				id := t.Expect.Faults[i-faultResultsAt].Rule
				switch {
				case signing.MatchesCredential(id):
					r.Name = "[redacted]"
				case proxy.UnsafeFaultLabel(sensitive, id):
					r.Name = "fault REDACTED"
				case liveRegistry != nil && proxy.UnsafeFaultLabel(liveRegistry, id):
					r.Name = "[redacted]"
				default:
					r.Name = "fault " + id
				}
			} else if active && proxy.UnsafeFaultLabel(sensitive, r.Name) {
				r.Name = "REDACTED"
			} else {
				r.Name = ScreenAssertionName(r.Name)
			}
			if active {
				for j, failure := range r.Failures {
					if sensitive.Matches(failure) {
						r.Failures[j] = "REDACTED"
					}
				}
			}
		}
	}()
	redactDiagnostics := t.HasSigning()
	opts := proxy.Options{CA: ca, UpstreamCA: upstreamRoots, UpstreamAllow: t.UpstreamAllow, TLSPassthrough: t.TLSPassthrough, Demo: isDemo, RequireUpstreamAllow: true, SigningEnabled: redactDiagnostics}
	var stepSigners sync.Map
	if redactDiagnostics && !replay {
		opts.TakeStepSigner = func(remoteAddr string) func(http.Header) bool {
			sign, _ := stepSigners.LoadAndDelete(remoteAddr)
			if sign == nil {
				return nil
			}
			return sign.(func(http.Header) bool)
		}
	}
	if replay {
		opts.CassetteUpstream = t.CassetteUpstream()
	}
	p.SetOptions(opts)
	if redactDiagnostics {
		registry := p.SigningSensitive()
		for _, step := range t.Script {
			if step.HTTP != nil && step.HTTP.Signing != nil {
				step.HTTP.Signing.ObserveSecret(registry)
			}
		}
		registerRules := func(rules []fault.Rule) {
			for _, rule := range rules {
				// A configured key needs protection even if the rule never runs.
				rule.Enabled = true
				if config, ok := rule.FreshSigning(); ok {
					config.ObserveSecret(registry)
				}
			}
		}
		registerRules(t.Rules)
		for _, change := range t.ConfigChanges {
			registerRules(change.Rules)
		}
	}
	transportError := func(err error) error {
		if redactDiagnostics {
			return errors.New("transport failure on signing-enabled tape")
		}
		return err
	}
	var outcomeMu sync.Mutex
	type wsEvidence struct {
		drop    time.Time
		delay   time.Time
		delayAt time.Time
		corrupt time.Time
	}
	type outcome struct {
		proxy.Outcome
		messages map[uint64]wsEvidence
		limit    uint64
	}
	outcomes := map[uint64]*outcome{}
	p.OnOutcome = func(o proxy.Outcome) {
		frameErrors.Observe(o)
		outcomeMu.Lock()
		defer outcomeMu.Unlock()
		prev := outcomes[o.Seq]
		if prev == nil {
			prev = &outcome{}
			outcomes[o.Seq] = prev
		}
		prev.Reset = prev.Reset || o.Reset
		prev.H2Fault = prev.H2Fault || o.H2Fault
		if o.Err != nil {
			prev.Err = transportError(o.Err)
		}
		switch o.WSAction {
		case "close_1006", "truncate":
			prev.WSAction = o.WSAction
		case "drop", "delay", "corrupt":
			if o.WSMessage == 0 || o.WSMessage > prev.limit {
				break
			}
			if prev.messages == nil {
				prev.messages = make(map[uint64]wsEvidence)
			}
			ev := prev.messages[o.WSMessage]
			switch o.WSAction {
			case "drop":
				if ev.drop.IsZero() {
					ev.drop = time.Now()
				}
			case "delay":
				if o.WSUntil.After(ev.delay) {
					ev.delay, ev.delayAt = o.WSUntil, time.Now()
				}
			case "corrupt":
				if ev.corrupt.IsZero() {
					ev.corrupt = time.Now()
				}
			}
			prev.messages[o.WSMessage] = ev
		}
	}
	getOutcome := func(seq uint64) outcome {
		outcomeMu.Lock()
		defer outcomeMu.Unlock()
		if o := outcomes[seq]; o != nil {
			copy := *o
			if o.messages != nil {
				copy.messages = make(map[uint64]wsEvidence, len(o.messages))
				for k, v := range o.messages {
					copy.messages[k] = v
				}
			}
			return copy
		}
		return outcome{}
	}
	p.SetSeq(t.StartSeq)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer listener.Close()
	serve, err := p.PrepareServe(listener, t.ScheduledRules()...)
	if err != nil {
		return nil, err
	}
	go serve()
	serverURL := "http://" + listener.Addr().String()
	client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	broken := false
	type streamResult struct {
		seq    uint64
		ticker bool
		ch     <-chan error
	}
	var streams []streamResult
	sseResults := map[string]streamEvidence{}
	grpcResults := map[string]int{}
	startRun := time.Now()
	var configMu sync.Mutex
	applied := make([]bool, len(t.ConfigChanges))
	applyChanges := func(seq uint64) {
		configMu.Lock()
		defer configMu.Unlock()
		for i, c := range t.ConfigChanges {
			if applied[i] {
				continue
			}
			due := c.AtMS != nil && time.Since(startRun) >= time.Duration(*c.AtMS)*time.Millisecond
			if c.AtMS == nil {
				due = seq >= c.BeforeSeq
			}
			if due && p.SetConfig(fault.Config{Seed: c.Seed, Rules: c.Rules}) == nil {
				applied[i] = true
			}
		}
	}
	for _, c := range t.ConfigChanges {
		if c.AtMS == nil {
			continue
		}
		at := *c.AtMS
		go func() {
			timer := time.NewTimer(time.Until(startRun.Add(time.Duration(at) * time.Millisecond)))
			defer timer.Stop()
			select {
			case <-timer.C:
				applyChanges(0)
			case <-ctx.Done():
			}
		}()
	}
	for stepIndex, s := range t.Script {
		if s.HTTP != nil {
			copy := *s.HTTP
			copy.URL = strings.ReplaceAll(copy.URL, "${DEMO_TLS}", demoTLS)
			s.HTTP = &copy
		}
		if s.Stream != nil {
			copy := *s.Stream
			copy.URL = strings.ReplaceAll(copy.URL, "${DEMO_TLS}", demoTLS)
			s.Stream = &copy
		}
		if s.GRPC != nil {
			copy := *s.GRPC
			copy.URL = strings.ReplaceAll(copy.URL, "${DEMO_TLS}", demoTLS)
			s.GRPC = &copy
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if wait := time.Until(startRun.Add(time.Duration(s.AtMS) * time.Millisecond)); wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
		}
		if s.HTTP != nil || s.WS != nil || s.Stream != nil || s.GRPC != nil {
			if s.Seq != 0 {
				p.SetSeq(s.Seq - 1)
			}
			applyChanges(p.Seq() + 1)
		}
		switch {
		case s.SleepMS > 0:
			timer := time.NewTimer(time.Duration(s.SleepMS) * time.Millisecond)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
		case s.HTTP != nil:
			if s.HTTP.Signing != nil && signing.HTTP2DebugEnabled() {
				return []Result{{Name: s.Name, Failures: []string{signing.HTTP2DebugRefusal}}}, nil
			}
			method := s.HTTP.Method
			if method == "" {
				method = http.MethodGet
			}
			requestURL := serverURL + s.HTTP.Path
			if s.HTTP.URL != "" {
				requestURL = s.HTTP.URL
			}
			req, e := http.NewRequestWithContext(ctx, method, requestURL, strings.NewReader(s.HTTP.Body))
			if e != nil {
				return nil, e
			}
			for k, v := range s.HTTP.Headers {
				req.Header.Set(k, v)
			}
			req = observeSigningRequest(req, p.SigningSensitive())
			tr, e := replayTransport(req, serverURL, s.HTTP.URL != "", s.HTTP.Proto, roots)
			if e != nil {
				return nil, fmt.Errorf("step %s: %w", s.Name, e)
			}
			stepClient := &http.Client{Transport: tr, CheckRedirect: client.CheckRedirect}
			if replay {
				stepClient.CheckRedirect = func(next *http.Request, via []*http.Request) error {
					if len(via) >= 10 || next.URL.Scheme != "http" || next.URL.Host != listener.Addr().String() || next.URL.User != nil {
						return http.ErrUseLastResponse
					}
					var bodyDigest [sha256.Size]byte
					preserveBody := next.Response != nil && (next.Response.StatusCode == http.StatusTemporaryRedirect || next.Response.StatusCode == http.StatusPermanentRedirect)
					if preserveBody {
						hash := sha256.New()
						if next.GetBody != nil {
							body, err := next.GetBody()
							if err != nil {
								return http.ErrUseLastResponse
							}
							_, err = io.Copy(hash, body)
							body.Close()
							if err != nil {
								return http.ErrUseLastResponse
							}
						}
						copy(bodyDigest[:], hash.Sum(nil))
					}
					for _, step := range t.Script[stepIndex+1:] {
						var method, path, rawURL, body string
						switch {
						case step.HTTP != nil:
							method, path, rawURL, body = step.HTTP.Method, step.HTTP.Path, step.HTTP.URL, step.HTTP.Body
						case step.Stream != nil:
							method, path, rawURL, body = step.Stream.Method, step.Stream.Path, step.Stream.URL, step.Stream.Body
						default:
							continue
						}
						if method == "" {
							method = http.MethodGet
						}
						hopURL := serverURL + path
						if rawURL != "" {
							hopURL = strings.ReplaceAll(rawURL, "${DEMO_TLS}", demoTLS)
						}
						hop, err := url.Parse(hopURL)
						if err == nil && method == next.Method && hop.Scheme == next.URL.Scheme && hop.Host == next.URL.Host && hop.RequestURI() == next.URL.RequestURI() &&
							(!preserveBody || sha256.Sum256([]byte(body)) == bodyDigest) {
							return http.ErrUseLastResponse
						}
					}
					return nil
				}
			}
			seq := p.Seq() + 1
			resign := false
			var cancelSign context.CancelCauseFunc
			if c := s.HTTP.Signing; c != nil && c.Mode != "preserve" {
				// Fresh signatures are bound to this delivery, not to any redirect.
				req.Close = true
				stepClient.CheckRedirect = client.CheckRedirect
				body := []byte(s.HTTP.Body)
				sign := func(header http.Header) bool {
					return c.Apply(header, body, p.SigningSensitive())
				}
				// CONNECT may be opaque, so its client must sign after the handshake.
				if !replay && s.HTTP.URL != "" && req.URL.Scheme == "https" {
					if os.Getenv(c.SecretEnv) == "" {
						return missingStepSigning(s.Name, c), nil
					}
					stepClient.Transport = stepRoundTripper(func(request *http.Request) (*http.Response, error) {
						// The client may clone headers to set Authorization for URL userinfo.
						signed, cancel := signing.AtConnection(request, false, sign)
						cancelSign = cancel
						resp, err := tr.RoundTrip(signed)
						if context.Cause(signed.Context()) == signing.ErrMissingSecret {
							return nil, signing.ErrMissingSecret
						}
						return resp, err
					})
				} else if !sign(req.Header) {
					return missingStepSigning(s.Name, c), nil
				}
				if !replay {
					// Intercepted requests also re-sign at the upstream connection.
					// Bind the signer to this local TCP connection, not a client header.
					resign = true
					req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
						GotConn: func(info httptrace.GotConnInfo) {
							stepSigners.Store(info.Conn.LocalAddr().String(), sign)
						},
					}))
				}
			}
			resp, e := stepClient.Do(req)
			if resign {
				stepSigners.Clear()
			}
			tr.CloseIdleConnections()
			if errors.Is(e, signing.ErrMissingSecret) {
				cancelSign(nil)
				return missingStepSigning(s.Name, s.HTTP.Signing), nil
			}
			transportFailure := false
			if e == nil {
				observeSigningResponse(resp, p.SigningSensitive())
				transportFailure = resp.Header.Get(proxy.TransportErrorHeader) != ""
				if (s.HTTP.Proto == "h2" || s.HTTP.Proto == "h2c") && resp.ProtoMajor != 2 {
					resp.Body.Close()
					if cancelSign != nil {
						cancelSign(nil)
					}
					return nil, fmt.Errorf("step %s: expected HTTP/2, got %s", s.Name, resp.Proto)
				}
				_, e = io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
			}
			if cancelSign != nil {
				cancelSign(nil)
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if e != nil && (s.HTTP.Proto == "h2c" || s.HTTP.Proto == "h2") {
				if err := p.Wait(ctx); err != nil {
					return nil, err
				}
			}
			o := getOutcome(seq)
			if o.Err != nil {
				return nil, fmt.Errorf("step %s: %w", s.Name, o.Err)
			}
			if transportFailure {
				return nil, fmt.Errorf("step %s: proxy transport failure", s.Name)
			}
			if e != nil && !o.Reset && !o.H2Fault {
				return nil, fmt.Errorf("step %s: %w", s.Name, transportError(e))
			}
		case s.WS != nil:
			seq := p.Seq() + 1
			count := s.WS.Frames
			if count == 0 {
				count = 3
			}
			outcomeMu.Lock()
			outcomes[seq] = &outcome{limit: uint64(count)}
			outcomeMu.Unlock()
			stream, e := startWS(ctx, serverURL, *s.WS, isDemo, func(message uint64) {
				outcomeMu.Lock()
				delete(outcomes[seq].messages, message)
				outcomeMu.Unlock()
			})
			if e != nil {
				o := getOutcome(seq)
				if o.Err != nil {
					return nil, fmt.Errorf("step %s: %w", s.Name, o.Err)
				}
				if !abruptWS(o.WSAction, e) {
					return nil, fmt.Errorf("step %s: %w", s.Name, e)
				}
				failed := make(chan error, 1)
				failed <- e
				stream = failed
			}
			streams = append(streams, streamResult{seq: seq, ticker: isDemo && strings.SplitN(s.WS.Path, "?", 2)[0] == "/ws/ticker", ch: stream})
		case s.Stream != nil:
			if err := validateStepProtocol(s.Stream.URL, s.Stream.Proto); err != nil {
				return nil, fmt.Errorf("step %s: %w", s.Name, err)
			}
			sseResults[s.Name] = func() streamEvidence {
				runID, admission, cleanup := p.WatchSSEAdmission()
				defer cleanup()
				passthrough := t.TLSPassthrough
				if replay {
					passthrough = nil
				}
				return runStreamWithAdmission(ctx, serverURL, *s.Stream, nil, runID, admission, passthrough, t.TLSMITM, p.SigningSensitive(), roots)
			}()
		case s.GRPC != nil:
			status, e := runGRPCObserved(ctx, serverURL, *s.GRPC, p.SigningSensitive(), roots)
			if e != nil {
				return nil, fmt.Errorf("step %s: %w", s.Name, e)
			}
			grpcResults[s.Name] = status
		}
	}
	for _, stream := range streams {
		select {
		case e := <-stream.ch:
			o := getOutcome(stream.seq)
			if o.Err != nil {
				return nil, o.Err
			}
			if e != nil && !abruptWS(o.WSAction, e) {
				var failure *wsFailure
				allowed := false
				if errors.As(e, &failure) {
					ev := o.messages[failure.message]
					var ne net.Error
					if errors.As(failure.err, &ne) && ne.Timeout() {
						allowed = (!ev.drop.IsZero() && !ev.drop.After(failure.at)) ||
							(!ev.delayAt.IsZero() && !ev.delayAt.After(failure.at) && failure.at.Before(ev.delay))
					} else if failure.invalidTicker {
						allowed = !ev.corrupt.IsZero() && !ev.corrupt.After(failure.at)
					}
				}
				if !allowed {
					return nil, fmt.Errorf("websocket sequence %d: %w", stream.seq, e)
				}
			}
			if stream.ticker {
				broken = e != nil
			}
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if err := p.Wait(ctx); err != nil {
		return nil, err
	}
	outcomeMu.Lock()
	for _, o := range outcomes {
		if o.Err != nil {
			outcomeMu.Unlock()
			return nil, o.Err
		}
	}
	outcomeMu.Unlock()
	results = make([]Result, 0, len(t.Assertions))
	diagnostics := assertionDiagnostics{remaining: assertionDiagnosticBudget, redact: redactDiagnostics, screenCredentials: screenCredentials, live: liveRegistry}
	diagnostics.onClip = func(index int) {
		clippedDiagnostics = append(clippedDiagnostics, [2]int{len(results), index})
	}
	bindDiagnostics := func() {
		diagnostics.sensitive = p.SigningSensitive()
		if screenCredentials && previewRegistry == nil {
			// Observations made before the first preview can be used directly.
			previewRegistry = diagnostics.sensitive
			_, previewRevision = previewRegistry.State()
		}
	}
	recordPreviews := func(start, end int) {
		report.assertionPreviews = append(report.assertionPreviews, struct{ result, start, end int }{len(results), start, end})
	}
	if screenCredentials {
		diagnostics.onPreview = func(index int) { recordPreviews(index, index+1) }
	}
	for _, a := range t.Assertions {
		result := Result{Name: ScreenAssertionName(a.Name), Failures: []string{}}
		if a.StreamStep != "" {
			e, ok := sseResults[a.StreamStep]
			if !ok {
				result.Failures = append(result.Failures, "unknown stream step")
			} else {
				bindDiagnostics()
				result.Failures = checkStreamScreened(a, e, &diagnostics)
			}
			results = append(results, result)
			continue
		}
		if a.GRPCStep != "" {
			status, ok := grpcResults[a.GRPCStep]
			if !ok {
				result.Failures = append(result.Failures, "unknown grpc step")
			} else if a.ExpectGRPCStatus != nil && status != *a.ExpectGRPCStatus {
				result.Failures = append(result.Failures, fmt.Sprintf("grpc_status: expected %d, got %d", *a.ExpectGRPCStatus, status))
			}
			results = append(results, result)
			continue
		}
		start := time.Now()
		base := serverURL
		if a.Direct {
			base = app.URL
		}
		seq := p.Seq() + 1
		if !a.Direct {
			applyChanges(seq)
		}
		req, e := http.NewRequestWithContext(ctx, http.MethodGet, base+a.HTTPGet, nil)
		if e != nil {
			return nil, e
		}
		resp, e := client.Do(req)
		if e != nil {
			return nil, fmt.Errorf("assertion %s: %w", result.Name, transportError(e))
		}
		if !a.Direct && resp.Header.Get(proxy.TransportErrorHeader) != "" {
			resp.Body.Close()
			return nil, fmt.Errorf("assertion %s: proxy transport failure", result.Name)
		}
		var body []byte
		if len(a.JSONEq) > 0 {
			body, e = io.ReadAll(io.LimitReader(resp.Body, 4<<20+1))
			if e == nil && len(body) > 4<<20 {
				e = fmt.Errorf("assertion response exceeds 4 MiB")
			}
		} else {
			_, e = io.Copy(io.Discard, resp.Body)
		}
		resp.Body.Close()
		if e != nil {
			return nil, transportError(e)
		}
		if !a.Direct {
			if o := getOutcome(seq); o.Err != nil {
				return nil, fmt.Errorf("assertion %s: %w", result.Name, o.Err)
			}
		}
		elapsed := time.Since(start)
		if a.ExpectStatus != 0 && resp.StatusCode != a.ExpectStatus {
			result.Failures = append(result.Failures, fmt.Sprintf("status: expected %d, got %d", a.ExpectStatus, resp.StatusCode))
		}
		if a.MaxLatencyMS > 0 && elapsed > time.Duration(a.MaxLatencyMS)*time.Millisecond {
			result.Failures = append(result.Failures, fmt.Sprintf("latency_ms: expected <= %d, got %d", a.MaxLatencyMS, elapsed.Milliseconds()))
		}
		if len(a.JSONEq) > 0 {
			bindDiagnostics()
			start := len(result.Failures)
			var data map[string]any
			decoder := json.NewDecoder(bytes.NewReader(body))
			diagnostics.rawJSON = body
			decoder.UseNumber()
			e := decoder.Decode(&data)
			if e == nil {
				var extra any
				if e = decoder.Decode(&extra); e == nil {
					e = fmt.Errorf("multiple JSON documents")
				} else if e == io.EOF {
					e = nil
				}
			}
			if e != nil {
				message := "invalid JSON response"
				if !redactDiagnostics && !diagnostics.matches(e.Error()) {
					message += ": " + e.Error()
				}
				result.Failures = append(result.Failures, message)
			} else {
				if _, ok := data["ws_broken"]; ok && broken && isDemo && a.HTTPGet == "/api/state" {
					data["ws_broken"] = true
				}
				diagnostics.offset = start
				result.Failures = append(result.Failures, diagnostics.compare(data, a.JSONEq, nil)...)
			}
			if screenCredentials && len(result.Failures) > start {
				recordPreviews(start, len(result.Failures))
			}
		}
		results = append(results, result)
	}
	if err := p.Wait(ctx); err != nil {
		return nil, err
	}
	outcomeMu.Lock()
	for _, o := range outcomes {
		if o.Err != nil {
			outcomeMu.Unlock()
			return nil, o.Err
		}
	}
	outcomeMu.Unlock()
	stats := p.Stats()
	faultResultsAt = len(results)
	for _, expected := range t.Expect.Faults {
		actual := stats[expected.Rule].Applied
		r := Result{Failures: []string{}}
		if expected.MinApplied != nil && actual < *expected.MinApplied {
			r.Failures = append(r.Failures, fmt.Sprintf("applied: expected >= %d, got %d", *expected.MinApplied, actual))
		}
		if expected.MaxApplied != nil && actual > *expected.MaxApplied {
			r.Failures = append(r.Failures, fmt.Sprintf("applied: expected <= %d, got %d", *expected.MaxApplied, actual))
		}
		results = append(results, r)
	}
	return results, nil
}

func observeSigningRequest(req *http.Request, sensitive *signing.Sensitive) *http.Request {
	if sensitive == nil {
		return req
	}
	sensitive.ObserveHeader(req.Header)
	remaining := 10 << 20
	return req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
		Got1xxResponse: func(_ int, header textproto.MIMEHeader) error {
			remaining -= 32
			for name, values := range header {
				for _, value := range values {
					remaining -= len(name) + len(value) + 32
				}
			}
			if remaining < 0 {
				return errors.New("upstream informational headers exceed limit")
			}
			sensitive.ObserveHeader(http.Header(header))
			return nil
		},
	}))
}

type observedSigningBody struct {
	io.ReadCloser
	response  *http.Response
	sensitive *signing.Sensitive
}

func (b *observedSigningBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		b.sensitive.ObserveHeader(b.response.Trailer)
	}
	return n, err
}

func observeSigningResponse(resp *http.Response, sensitive *signing.Sensitive) {
	if sensitive != nil {
		sensitive.ObserveHeader(resp.Header)
		resp.Body = &observedSigningBody{ReadCloser: resp.Body, response: resp, sensitive: sensitive}
	}
}

// CheckAssertionJSON compares the selected dotted keys against a JSON object.
func CheckAssertionJSON(body []byte, expected map[string]any, keys []string, sensitive ...*signing.Sensitive) []string {
	return checkAssertionJSON(body, expected, keys, false, sensitive)
}

// CheckAssertionJSONRedacted reports the first JSON mismatch without exposing values.
func CheckAssertionJSONRedacted(body []byte, expected map[string]any, sensitive ...*signing.Sensitive) []string {
	return checkAssertionJSON(body, expected, nil, true, sensitive)
}

func checkAssertionJSON(body []byte, expected map[string]any, keys []string, redact bool, registries []*signing.Sensitive) []string {
	var sensitive *signing.Sensitive
	if len(registries) != 0 {
		sensitive = registries[0]
	}
	var data map[string]any
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	err := decoder.Decode(&data)
	if err == nil {
		var extra any
		if err = decoder.Decode(&extra); err == nil {
			err = fmt.Errorf("multiple JSON documents")
		} else if err == io.EOF {
			err = nil
		}
	}
	if err != nil {
		if redact || sensitive.Active() && sensitive.Matches(err.Error()) {
			return []string{"invalid JSON response"}
		}
		return []string{"invalid JSON response: " + err.Error()}
	}
	budget := assertionDiagnostics{remaining: assertionDiagnosticBudget, redact: redact, sensitive: sensitive, rawJSON: body}
	return budget.compare(data, expected, keys)
}

const assertionDiagnosticBudget = 64 << 10

type assertionDiagnostics struct {
	remaining         int
	redact            bool
	sensitive         *signing.Sensitive
	live              *signing.Sensitive
	screenCredentials bool
	onClip            func(int)
	onPreview         func(int)
	offset            int
	rawJSON           []byte
}

func assertionValueMatches(matches func(string) bool, value any) bool {
	switch v := value.(type) {
	case string:
		return matches(v)
	case json.Number:
		return matches(string(v))
	case map[string]any:
		for key, item := range v {
			if matches(key) || assertionValueMatches(matches, item) {
				return true
			}
		}
	case []any:
		for _, item := range v {
			if assertionValueMatches(matches, item) {
				return true
			}
		}
	}
	return false
}

func (d *assertionDiagnostics) matches(value string) bool {
	if d.screenCredentials {
		return d.matchesDecoded(value)
	}
	return d.sensitive.Active() && d.sensitive.Matches(value) || d.live.Active() && d.live.Matches(value)
}

func (d *assertionDiagnostics) matchesDecoded(value string) bool {
	// Keep enough lookahead to screen encodings that cross the diagnostic preview boundary.
	prefix := value[:min(len(value), assertionDiagnosticBudget)]
	for len(prefix) < len(value) && !utf8.RuneStart(value[len(prefix)]) {
		prefix = prefix[:len(prefix)-1]
	}
	return signing.MatchesCredential(value) || d.sensitive.Active() && d.sensitive.Matches(value) ||
		d.live.Active() && d.live.Matches(value) || proxy.UnsafeMismatchValue(d.sensitive, prefix) ||
		d.live.Active() && proxy.UnsafeMismatchValue(d.live, prefix)
}

func rawAssertionValue(raw []byte, parts []string) []byte {
	for _, part := range parts {
		var object map[string]json.RawMessage
		if json.Unmarshal(raw, &object) != nil {
			return nil
		}
		raw = object[part]
	}
	return raw
}

func sensitiveHeaderPair(raw []byte, path string) bool {
	parts := strings.Split(path, ".")
	if parts[len(parts)-1] != "value" {
		return false
	}
	raw = rawAssertionValue(raw, parts[:len(parts)-1])
	decoder := json.NewDecoder(bytes.NewReader(raw))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return false
	}
	for decoder.More() {
		name, err := decoder.Token()
		if err != nil {
			return false
		}
		var value json.RawMessage
		if decoder.Decode(&value) != nil {
			return false
		}
		if name == "name" {
			var header string
			if json.Unmarshal(value, &header) == nil && signing.SensitiveHeader(header) {
				return true
			}
		}
	}
	return false
}

func (d *assertionDiagnostics) compare(data map[string]any, expected map[string]any, keys []string) []string {
	if keys == nil {
		keys = make([]string, 0, len(expected))
		for k := range expected {
			keys = append(keys, k)
		}
		sort.Strings(keys)
	}
	var failures []string
	var omitted int
	for _, k := range keys {
		var got any = data
		present := true
		sensitiveMember := false
		for part := range strings.SplitSeq(k, ".") {
			m, ok := got.(map[string]any)
			if !ok {
				present = false
				break
			}
			keyType, _ := m["kty"].(string)
			sensitiveMember = sensitiveMember || signing.SensitiveJWKMember(keyType, part)
			got, present = m[part]
			if !present {
				break
			}
			sensitiveMember = sensitiveMember || signing.SensitiveJSONMember(part, got)
		}
		eb, _ := json.Marshal(expected[k])
		var en any
		ed := json.NewDecoder(bytes.NewReader(eb))
		ed.UseNumber()
		ed.Decode(&en)
		if present && jsonEqual(en, got) {
			continue
		}
		label := k
		marker := "REDACTED"
		if d.screenCredentials && !d.redact {
			marker = "[redacted]"
		}
		if d.matchesDecoded(label) {
			label = marker
		}
		hideActual := assertionValueMatches(d.matchesDecoded, got)
		hideExpected := assertionValueMatches(d.matchesDecoded, en)
		if d.redact {
			if d.onClip != nil && len(label) > diagnosticPreviewLimit {
				d.onClip(d.offset)
			}
			if !present {
				return []string{diagnosticPreview(label) + ": missing JSON field"}
			}
			message := diagnosticPreview(label) + ": JSON value mismatch"
			if hideActual {
				message += " (REDACTED)"
			}
			return []string{message}
		}
		if d.remaining == 0 {
			omitted++
			continue
		}
		gb := []byte("<missing>")
		if present {
			gb, _ = json.Marshal(got)
		}
		credential := func(value []byte) bool {
			return len(value) != 0 && (value[0] == '{' || value[0] == '[') && signing.HasJSONCredential(string(value), nil)
		}
		if !present && !sensitiveMember {
			// Keep screening path names when there is no actual member to classify.
			for part := range strings.SplitSeq(k, ".") {
				if signing.SensitiveJSONMember(part, en) {
					sensitiveMember = true
					break
				}
			}
		}
		leaf := k[strings.LastIndexByte(k, '.')+1:]
		rawCredential := (len(gb) != 0 && (gb[0] == '{' || gb[0] == '[')) && credential(rawAssertionValue(d.rawJSON, strings.Split(k, ".")))
		if sensitiveMember || sensitiveHeaderPair(d.rawJSON, k) || signing.SensitiveJSONMember(leaf, en) || credential(eb) || credential(gb) || rawCredential {
			hideActual, hideExpected = true, true
		}
		if hideActual && present {
			gb = []byte(marker)
		}
		if hideExpected {
			eb = []byte(marker)
		}
		failure := fmt.Sprintf("%s: expected %s, got %s", diagnosticPreview(label), diagnosticPreview(string(eb)), diagnosticPreview(string(gb)))
		if len(failure) > d.remaining {
			d.remaining = 0
			omitted++
			continue
		}
		if d.onClip != nil && (len(label) > diagnosticPreviewLimit || len(eb) > diagnosticPreviewLimit || len(gb) > diagnosticPreviewLimit) {
			d.onClip(d.offset + len(failures))
		}
		d.remaining -= len(failure)
		failures = append(failures, failure)
	}
	if omitted != 0 {
		failures = append(failures, fmt.Sprintf("%d JSON mismatches omitted (diagnostics truncated)", omitted))
	}
	return failures
}

const diagnosticPreviewLimit = 256

func diagnosticPreview(s string) string {
	if len(s) <= diagnosticPreviewLimit {
		return s
	}
	return strings.ToValidUTF8(s[:diagnosticPreviewLimit], "") + "… (truncated)"
}
func jsonEqual(a, b any) bool {
	if x, ok := a.(json.Number); ok {
		y, ok := b.(json.Number)
		if !ok {
			return false
		}
		xr, xok := new(big.Rat).SetString(string(x))
		yr, yok := new(big.Rat).SetString(string(y))
		return xok && yok && xr.Cmp(yr) == 0
	}
	if x, ok := a.([]any); ok {
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for i := range x {
			if !jsonEqual(x[i], y[i]) {
				return false
			}
		}
		return true
	}
	if x, ok := a.(map[string]any); ok {
		y, ok := b.(map[string]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for k, v := range x {
			z, ok := y[k]
			if !ok || !jsonEqual(v, z) {
				return false
			}
		}
		return true
	}
	return reflect.DeepEqual(a, b)
}

type wsFailure struct {
	err           error
	message       uint64
	at            time.Time
	invalidTicker bool
}

func (e *wsFailure) Error() string { return e.err.Error() }
func (e *wsFailure) Unwrap() error { return e.err }

func abruptWS(action string, err error) bool {
	if action != "close_1006" && action != "truncate" {
		return false
	}
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)
}
func startWS(ctx context.Context, base string, w WS, isDemo bool, progress ...func(uint64)) (<-chan error, error) {
	u, err := url.Parse(base)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{}
	conn, err := d.DialContext(ctx, "tcp", u.Host)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	fail := func(e error) (<-chan error, error) { stop(); conn.Close(); return nil, e }
	timeout := time.Duration(w.TimeoutMS) * time.Millisecond
	if timeout == 0 {
		timeout = 3 * time.Second
	}
	setDeadline := func() {
		deadline := time.Now().Add(timeout)
		if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
			deadline = d
		}
		conn.SetDeadline(deadline)
	}
	setDeadline()
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return fail(err)
	}
	key := base64.StdEncoding.EncodeToString(nonce[:])
	if _, err = fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\n\r\n", w.Path, u.Host, key); err != nil {
		return fail(err)
	}
	reader := bufio.NewReader(conn)
	req := &http.Request{Method: http.MethodGet}
	resp, err := http.ReadResponse(reader, req)
	if err != nil {
		return fail(err)
	}
	if resp.StatusCode != 101 || resp.Header.Get("Sec-WebSocket-Accept") != wsframe.AcceptKey(key) {
		return fail(fmt.Errorf("websocket handshake returned %s", resp.Status))
	}
	if isDemo && strings.SplitN(w.Path, "?", 2)[0] == "/ws/ticker" && timeout > 2500*time.Millisecond {
		timeout = 2500 * time.Millisecond
	}
	setDeadline()
	for _, msg := range w.Messages {
		if err = wsframe.Write(conn, wsframe.Frame{Fin: true, Opcode: 1, Payload: []byte(msg)}, true); err != nil {
			return fail(err)
		}
	}
	result := make(chan error, 1)
	go func() {
		defer conn.Close()
		defer stop()
		var failure error
		defer func() { result <- failure }()
		count := w.Frames
		if count == 0 {
			count = 3
		}
		isTicker := isDemo && strings.SplitN(w.Path, "?", 2)[0] == "/ws/ticker"
		setDeadline()
		var message []byte
		var opcode byte
		for i := 0; i < count; {
			frame, e := wsframe.Read(reader, false)
			if e != nil {
				failure = &wsFailure{err: e, message: uint64(i + 1), at: time.Now()}
				return
			}
			if frame.Opcode == 8 {
				failure = fmt.Errorf("websocket closed before requested messages")
				return
			}
			switch frame.Opcode {
			case 1, 2, 0:
				if frame.Opcode != 0 {
					if opcode != 0 {
						failure = fmt.Errorf("interleaved websocket messages")
						return
					}
					opcode = frame.Opcode
				} else if opcode == 0 {
					failure = fmt.Errorf("unexpected continuation")
					return
				}
				if len(message)+len(frame.Payload) > wsframe.MaxPayload {
					failure = fmt.Errorf("websocket message too large")
					return
				}
				if isTicker {
					message = append(message, frame.Payload...)
				}
				if !frame.Fin {
					continue
				}
				if isTicker && (opcode != 1 || !json.Valid(message)) {
					failure = &wsFailure{err: fmt.Errorf("invalid ticker message"), message: uint64(i + 1), at: time.Now(), invalidTicker: true}
					return
				}
				message = nil
				opcode = 0
				i++
				if len(progress) != 0 {
					progress[0](uint64(i))
				}
				setDeadline()
			case 9:
				if e := wsframe.Write(conn, wsframe.Frame{Fin: true, Opcode: 10, Payload: frame.Payload}, true); e != nil {
					failure = e
					return
				}
			}
		}
	}()
	return result, nil
}
