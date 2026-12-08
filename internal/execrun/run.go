package execrun

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/hardw00t/glitchdeck/internal/demo"
	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/localweb"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/tape"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
	"github.com/hardw00t/glitchdeck/internal/tlsmitm"
	"github.com/hardw00t/glitchdeck/internal/ui"
)

type Options struct {
	Command              []string
	TapePath, TapeOut    string
	Mode                 string
	TapeDestination      *Destination
	RedactSecrets        *bool
	OmitRecordAllow      bool
	RecordSigningGuard   func(tape.Tape, bool) (func([]byte, func() error) (bool, error), error)
	Target               string
	Listen               string
	UI                   string
	Timeout              time.Duration
	Grace                time.Duration
	TLS                  bool
	CADir                string
	NoProxy              string
	UpstreamAllow        []string
	TLSPassthrough       []string
	UpstreamCA           string
	InsecureUpstream     bool
	ProxyAuth            bool
	IngressTokenEnv      *string
	JSON                 bool
	AllowRemote          bool
	AllowLoopbackEgress  bool
	AllowZeroTraffic     bool
	Seed                 *uint64
	Dir                  string
	DetachStdio          bool
	TailBytes            int
	RequireUpstreamAllow bool
	javaHome             bool
	listen               func(string, string) (net.Listener, error)
}
type Exec struct {
	Cmd                         []string           `json:"cmd"`
	ProxyURL                    string             `json:"proxy_url"`
	UIURL                       string             `json:"ui_url,omitempty"`
	ExitCode                    int                `json:"exit_code"`
	TimedOut                    bool               `json:"timed_out"`
	StdoutTail                  string             `json:"stdout_tail"`
	StderrTail                  string             `json:"stderr_tail"`
	StdoutBytes                 int64              `json:"stdout_bytes"`
	StderrBytes                 int64              `json:"stderr_bytes"`
	StdoutTruncated             bool               `json:"stdout_truncated,omitempty"`
	StderrTruncated             bool               `json:"stderr_truncated,omitempty"`
	Warnings                    []string           `json:"warnings,omitempty"`
	PID                         int                `json:"pid,omitempty"`
	LeakedPIDs                  []int              `json:"leaked_pids"`
	TLSHandshakeFailures        []json.RawMessage  `json:"tls_handshake_failures,omitempty"`
	TLSHandshakeFailureCount    uint64             `json:"tls_handshake_failure_count,omitempty"`
	TLSHandshakeFailuresOmitted uint64             `json:"tls_handshake_failures_omitted,omitempty"`
	NoProxy                     string             `json:"no_proxy"`
	NoProxyDropped              []string           `json:"no_proxy_dropped,omitempty"`
	Traffic                     proxy.TrafficStats `json:"traffic"`
	stdoutBoundaryVerified      bool
	stderrBoundaryVerified      bool
}
type Summary struct {
	AssertionsTotal  int    `json:"assertions_total"`
	AssertionsPassed int    `json:"assertions_passed"`
	AssertionsFailed int    `json:"assertions_failed"`
	RequestsTotal    uint64 `json:"requests_total"`
	FaultsTriggered  uint64 `json:"faults_triggered"`
}
type Assertion struct {
	Name     string   `json:"name"`
	Passed   bool     `json:"passed"`
	Failures []string `json:"failures"`
}
type Envelope struct {
	SchemaVersion        int                     `json:"schema_version"`
	Command              string                  `json:"command"`
	OK                   bool                    `json:"ok"`
	ExitCode             int                     `json:"exit_code"`
	Tape                 string                  `json:"tape"`
	Target               *string                 `json:"target,omitempty"`
	DurationMS           int64                   `json:"duration_ms"`
	Summary              Summary                 `json:"summary"`
	FaultsTriggered      []any                   `json:"faults_triggered"`
	SigningSecretMissing map[string]uint64       `json:"signing_secret_missing,omitempty"`
	FrameErrors          []proxy.FrameErrorEntry `json:"frame_errors,omitempty"`
	FrameErrorsOmitted   uint64                  `json:"frame_errors_omitted,omitempty"`
	Assertions           []Assertion             `json:"assertions"`
	Diff                 []string                `json:"diff"`
	Exec                 *Exec                   `json:"exec,omitempty"`
	Error                any                     `json:"error"`
}

func NewEnvelope(command, path, target string) Envelope {
	e := Envelope{SchemaVersion: 2, Command: command, Tape: path, FaultsTriggered: []any{}, Assertions: []Assertion{}, Diff: []string{}}
	if target == "" || target == "demo" {
		e.Target = &target
	} else if u, err := proxy.ParseExplicitTarget(target); err == nil {
		if authority := publicTargetAuthority(u, false); authority != "" {
			public := u.Scheme + "://" + authority
			e.Target = &public
		}
	}
	return e
}

func publicTargetAuthority(u *url.URL, includeDefaultPort bool) string {
	host := proxy.DiagnosticHostname(u.Hostname())
	if host == "" {
		return ""
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return ""
		}
		return net.JoinHostPort(host, strconv.FormatUint(n, 10))
	}
	if includeDefaultPort {
		port := "80"
		if u.Scheme == "https" {
			port = "443"
		}
		return net.JoinHostPort(host, port)
	}
	if strings.Contains(host, ":") {
		return "[" + host + "]"
	}
	return host
}

func (e *Envelope) SetResults(results []tape.Result) {
	for _, r := range results {
		r.Name = tape.ScreenAssertionName(r.Name)
		if r.Failures == nil {
			r.Failures = []string{}
		}
		ok := len(r.Failures) == 0
		e.Assertions = append(e.Assertions, Assertion{Name: r.Name, Passed: ok, Failures: r.Failures})
		for _, failure := range r.Failures {
			e.Diff = append(e.Diff, r.Name+": "+failure)
		}
		e.Summary.AssertionsTotal++
		if ok {
			e.Summary.AssertionsPassed++
		} else {
			e.Summary.AssertionsFailed++
		}
	}
}

type helperReport struct {
	Leaked     []int  `json:"leaked"`
	SpawnCode  int    `json:"spawn_code"`
	SpawnError string `json:"spawn_error"`
}

var lowerAWSKeyID = regexp.MustCompile(`akia[a-z0-9]{16}`)

func Run(ctx context.Context, t tape.Tape, o Options) (result Envelope) {
	var safeRecordMessage string
	signingEnabled := t.HasSigning()
	var p *proxy.Proxy
	var reportSigning signing.Sensitive
	registerSigning := func(registry *signing.Sensitive) {
		for _, step := range t.Script {
			if step.HTTP != nil && step.HTTP.Signing != nil {
				step.HTTP.Signing.ObserveSecret(registry)
			}
		}
		for _, change := range t.ConfigChanges {
			for _, rule := range change.Rules {
				rule.Enabled = true
				if c, ok := rule.FreshSigning(); ok {
					c.ObserveSecret(registry)
				}
			}
		}
	}
	registerSigning(&reportSigning)
	for _, rule := range t.Rules {
		rule.Enabled = true
		if c, ok := rule.FreshSigning(); ok {
			c.ObserveSecret(&reportSigning)
		}
	}
	liveReportSigning := func() *signing.Sensitive {
		if p != nil {
			reportSigning.MergeFrom(p.SigningSensitive())
		}
		return &reportSigning
	}
	defer func() { result.ScreenSigningOutput(liveReportSigning()) }()
	if o.Mode == "record" {
		defer func() {
			result.Tape, result.Target = "", nil
			result.FaultsTriggered, result.Assertions, result.Diff = []any{}, []Assertion{}, []string{}
			result.FrameErrors = nil
			result.FrameErrorsOmitted = 0
			if result.Exec != nil {
				result.Exec = &Exec{ExitCode: result.Exec.ExitCode, TimedOut: result.Exec.TimedOut, StdoutBytes: result.Exec.StdoutBytes, StderrBytes: result.Exec.StderrBytes}
				if signingEnabled {
					result.Exec.StdoutTruncated = result.Exec.StdoutBytes != 0
					result.Exec.StderrTruncated = result.Exec.StderrBytes != 0
				}
			}
			if detail, ok := result.Error.(map[string]string); ok {
				message := detail["code"]
				if safeRecordMessage != "" {
					message = safeRecordMessage
				}
				result.Error = map[string]string{"code": detail["code"], "message": message}
			}
		}()
	}
	start := time.Now()
	o.javaHome = os.Getenv("JAVA_HOME") != ""
	o.TLS = o.TLS || t.TLSMITM
	target := t.Target
	if o.Target != "" {
		target = o.Target
	}
	e := NewEnvelope("exec", o.TapePath, target)
	e.Exec = &Exec{}
	if signingEnabled {
		e.Exec.Cmd = []string{}
	} else {
		e.Exec.Cmd = reportCommand(o.Command)
	}
	warn := func(message string) {
		if o.Mode == "record" {
			return
		}
		if !o.DetachStdio {
			fmt.Fprintln(os.Stderr, message)
			return
		}
		if len(e.Exec.Warnings) < 16 {
			message = strings.ToValidUTF8(message, "�")
			if len(message) > 512 {
				message = message[:512]
				for !utf8.ValidString(message) {
					message = message[:len(message)-1]
				}
			}
			e.Exec.Warnings = append(e.Exec.Warnings, message)
		}
	}
	var caWarn func(string)
	if o.DetachStdio || o.Mode == "record" {
		caWarn = warn
	}
	finish := func(code int, kind string, err error) Envelope {
		e.ExitCode = code
		e.OK = code == 0
		e.DurationMS = time.Since(start).Milliseconds()
		if err != nil {
			if signingEnabled {
				switch kind {
				case "PROCESS_SETUP_FAILED":
					err = errors.New("could not set up child process")
				case "EXEC_SPAWN_FAILED":
					err = errors.New("could not start child process")
				}
			}
			e.Error = map[string]string{"code": kind, "message": err.Error()}
		}
		return e
	}
	if err := o.ValidateMode(); err != nil {
		if o.Mode == "record" && o.TapeOut == "" {
			safeRecordMessage = "--mode record requires --tape-out"
		}
		return finish(2, "USAGE_ERROR", err)
	}
	if err := t.CheckSigningDebug(); err != nil {
		return finish(2, err.Error(), err)
	}
	if o.Mode == "record" {
		for _, a := range t.Assertions {
			if a.HTTPGet == "" || a.Direct || a.MaxLatencyMS != 0 {
				return finish(2, "USAGE_ERROR", errors.New("record mode supports only proxied HTTP assertions without latency limits"))
			}
		}
	}
	replay := o.Mode == "replay"
	if replay {
		if t.Version == 3 && len(t.Cassettes) == 0 {
			return finish(1, "cassette_miss", &proxy.CassetteError{Kind: "cassette_miss"})
		}
		for _, assertion := range t.Assertions {
			if assertion.Direct {
				return finish(2, "USAGE_ERROR", fmt.Errorf("direct assertions are not available in replay mode"))
			}
		}
	}
	recordTarget := target
	if len(o.Command) == 0 {
		return finish(2, "USAGE_ERROR", fmt.Errorf("missing child command"))
	}
	if o.Listen == "" {
		o.Listen = "127.0.0.1:0"
	}
	host, _, err := net.SplitHostPort(o.Listen)
	if err != nil || (!o.AllowRemote && host != "localhost" && (net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback())) {
		return finish(2, "TARGET_INVALID", fmt.Errorf("listener must be loopback"))
	}
	if o.Timeout <= 0 {
		o.Timeout = 10 * time.Minute
	}
	if o.Grace <= 0 {
		o.Grace = 5 * time.Second
	}
	var demoHandler http.Handler
	var demoListener net.Listener
	if replay && target == "demo" {
		target = "http://127.0.0.1"
	}
	if !replay && target == "demo" {
		var e error
		demoListener, e = net.Listen("tcp", "127.0.0.1:0")
		if e != nil {
			return finish(3, "PROXY_START_FAILED", e)
		}
		defer demoListener.Close()
		target = "http://" + demoListener.Addr().String()
	}
	var parsed *url.URL
	if target != "" {
		if o.Target != "" || replay {
			parsed, err = proxy.ParseExplicitTarget(target)
		} else {
			parsed, err = proxy.ParseTarget(target)
			if err != nil {
				if _, explicitErr := proxy.ParseExplicitTarget(target); explicitErr == nil {
					err = fmt.Errorf("%w; for forward mode, omit target and use --tls with tape upstream_allow or --upstream-allow", err)
				}
			}
		}
		if err != nil {
			e.Target = nil
			return finish(2, "TARGET_INVALID", err)
		}
	}
	if replay && parsed != nil && parsed.Scheme == "https" {
		o.TLS = true
	}
	listen := o.listen
	if listen == nil {
		listen = net.Listen
	}
	listener, err := listen("tcp", o.Listen)
	if err != nil {
		return finish(3, "PROXY_START_FAILED", err)
	}
	defer listener.Close()
	seed := t.Seed
	if o.Seed != nil {
		seed = *o.Seed
	}
	bus := telemetry.New()
	evidence := newAssertionEvidence(t)
	var tlsFailures tlsFailureEvidence
	var hosts trafficHosts
	bus.SetObserver(func(event telemetry.Event) {
		evidence.observe(event)
		tlsFailures.observe(event)
		hosts.observe(event)
	})
	p = proxy.New(parsed, fault.Config{Seed: seed, Rules: t.Rules}, bus)
	var serveReplay []func()
	if demoListener != nil {
		demoHandler = demo.NewWithSigning(p.SigningSensitive)
		app := &http.Server{Handler: demoHandler, Protocols: demo.Protocols()}
		serveReplay = append(serveReplay, func() { app.Serve(demoListener) })
		defer app.Close()
	}
	var frameErrors proxy.FrameErrorLog
	p.OnOutcome = frameErrors.Observe
	p.SetSeq(t.StartSeq)
	defer p.Close()
	registerSigning(p.SigningSensitive())
	opts := proxy.Options{Demo: demoHandler != nil, UpstreamAllow: append(t.UpstreamAllow, o.UpstreamAllow...), TLSPassthrough: append(append([]string{}, t.TLSPassthrough...), o.TLSPassthrough...), InsecureUpstream: o.InsecureUpstream, AllowLoopbackEgress: o.AllowLoopbackEgress, RequireUpstreamAllow: o.RequireUpstreamAllow, SigningEnabled: signingEnabled}
	opts.SigningReport = &reportSigning
	opts.SuppressStderr = o.DetachStdio || o.Mode == "record"
	var demoTLSPhysical, targetPhysical string
	if replay {
		opts.CassetteUpstream = t.CassetteUpstream()
		opts.RewriteRequest = func(r *http.Request) {
			local, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
			direct := local != nil && (local.String() == targetPhysical || local.String() == demoTLSPhysical)
			if demoTLSPhysical != "" && (r.URL.Scheme == "https" && r.URL.Host == demoTLSPhysical || direct && local.String() == demoTLSPhysical) {
				*r = *proxy.WithReplayListenerOrigin(r, "https://"+demoTLSPhysical)
				r.URL.Scheme, r.URL.Host, r.Host = "https", "localhost", "localhost"
			} else if targetPhysical != "" && (r.URL.Scheme == parsed.Scheme && r.URL.Host == targetPhysical || direct && local.String() == targetPhysical) {
				*r = *proxy.WithReplayListenerOrigin(r, parsed.Scheme+"://"+targetPhysical)
				r.URL.Scheme, r.URL.Host, r.Host = parsed.Scheme, parsed.Host, parsed.Host
			}
		}
	}
	for i, pattern := range opts.TLSPassthrough {
		if err := proxy.ValidatePassthrough(pattern); err != nil {
			return finish(2, "USAGE_ERROR", fmt.Errorf("tls_passthrough[%d]: %w", i, err))
		}
	}
	if len(opts.TLSPassthrough) > 0 && !o.TLS {
		warn("tls-passthrough has no effect without --tls")
	}
	var scheduleStart time.Time
	var recording *ui.Recording
	var configMu sync.Mutex
	applied := make([]bool, len(t.ConfigChanges))
	applyChanges := func(seq uint64) {
		configMu.Lock()
		defer configMu.Unlock()
		for i, change := range t.ConfigChanges {
			if applied[i] {
				continue
			}
			due := change.AtMS != nil && time.Since(scheduleStart) >= time.Duration(*change.AtMS)*time.Millisecond
			if change.AtMS == nil {
				due = seq != 0 && seq >= change.BeforeSeq
			}
			if due {
				before, err := p.SetConfigAt(fault.Config{Seed: change.Seed, Rules: change.Rules})
				if err != nil {
					continue
				}
				if recording != nil {
					if seq != 0 {
						before = seq
					}
					recording.ConfigChanged(before, p.Config())
				}
				applied[i] = true
			}
		}
	}
	opts.BeforeRequest = applyChanges
	opts.OnAdmission = evidence.admit
	opts.OnReset = func() {
		registerSigning(p.SigningSensitive())
		evidence.reset()
		tlsFailures.reset()
		hosts.reset()
		frameErrors.Reset()
	}
	var system, sslCerts []byte
	if o.TLS || o.UpstreamCA != "" || os.Getenv("SSL_CERT_FILE") != "" || os.Getenv("SSL_CERT_DIR") != "" {
		system = systemPEM()
		sslCerts = inheritedCerts("SSL_CERT_FILE", caWarn)
		if path := os.Getenv("SSL_CERT_DIR"); path != "" {
			if info, err := os.Stat(path); err != nil || !info.IsDir() {
				const message = "ca: ignoring unreadable inherited SSL_CERT_DIR"
				if caWarn != nil {
					caWarn(message)
				} else {
					fmt.Fprintln(os.Stderr, message)
				}
			}
		}
		opts.UpstreamCA = proxyRoots(system, sslCerts)
	}
	if o.UpstreamCA != "" {
		data, x := os.ReadFile(o.UpstreamCA)
		if x != nil {
			return finish(3, "CA_ERROR", x)
		}
		if !opts.UpstreamCA.AppendCertsFromPEM(data) {
			return finish(3, "CA_ERROR", fmt.Errorf("invalid CA certificate"))
		}
	}
	env := []string{}
	if o.TLS {
		var ca *tlsmitm.CA
		if o.CADir != "" {
			ca, err = (tlsmitm.Store{Dir: o.CADir}).Load()
		} else {
			ca, err = tlsmitm.Ephemeral()
		}
		if err != nil {
			return finish(3, "CA_ERROR", err)
		}
		opts.CA = ca
		dir, x := os.MkdirTemp("", "glitchdeck-ca-")
		if x != nil {
			return finish(3, "CA_ERROR", x)
		}
		defer os.RemoveAll(dir)
		cert := dir + string(os.PathSeparator) + "ca.pem"
		bundle := dir + string(os.PathSeparator) + "bundle.pem"
		if x = os.WriteFile(cert, ca.PEM, 0600); x != nil {
			return finish(3, "CA_ERROR", x)
		}
		inherited := [][]byte{sslCerts}
		var node []byte
		if len(sslCerts) > 0 && len(opts.TLSPassthrough) > 0 {
			if _, set := os.LookupEnv("NODE_USE_SYSTEM_CA"); !set {
				env = append(env, "NODE_USE_SYSTEM_CA=1")
			}
		}
		for _, name := range []string{
			"REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "NODE_EXTRA_CA_CERTS",
			"GRPC_DEFAULT_SSL_ROOTS_FILE_PATH", "AWS_CA_BUNDLE", "DENO_CERT", "GIT_SSL_CAINFO", "PIP_CERT", "NPM_CONFIG_CAFILE", "CARGO_HTTP_CAINFO",
		} {
			certs := inheritedCerts(name, caWarn)
			inherited = append(inherited, certs)
			if name == "NODE_EXTRA_CA_CERTS" {
				node = certs
			}
		}
		inherited = append(inherited, ca.PEM)
		nodePath := filepath.Join(dir, "node-extra.pem")
		if x = os.WriteFile(bundle, certBundleWithSystem(system, inherited...), 0600); x != nil {
			return finish(3, "CA_ERROR", x)
		}
		if x = os.WriteFile(nodePath, certBundle(node, ca.PEM), 0600); x != nil {
			return finish(3, "CA_ERROR", x)
		}
		env = append(env, "GLITCHDECK_CA_CERT="+cert, "NODE_EXTRA_CA_CERTS="+nodePath, "SSL_CERT_FILE="+bundle, "REQUESTS_CA_BUNDLE="+bundle, "CURL_CA_BUNDLE="+bundle, "GRPC_DEFAULT_SSL_ROOTS_FILE_PATH="+bundle, "AWS_CA_BUNDLE="+bundle, "DENO_CERT="+bundle, "GIT_SSL_CAINFO="+bundle, "PIP_CERT="+bundle, "NPM_CONFIG_CAFILE="+bundle, "CARGO_HTTP_CAINFO="+bundle)
	}
	demoTLSAuthority := ""
	if opts.CA != nil && demoHandler != nil {
		l, e := net.Listen("tcp", "127.0.0.1:0")
		if e != nil {
			return finish(3, "PROXY_START_FAILED", e)
		}
		defer l.Close()
		cert, e := tlsmitm.NewMinter(opts.CA, 1, 0).For("localhost")
		if e != nil {
			return finish(3, "CA_ERROR", e)
		}
		opts.UpstreamCA.AddCert(opts.CA.Cert)
		protocols := demo.Protocols()
		protocols.SetHTTP2(true)
		server := &http.Server{Handler: demoHandler, Protocols: protocols, TLSConfig: &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS12}}
		serveReplay = append(serveReplay, func() { server.ServeTLS(l, "", "") })
		defer server.Close()
		demoTLSAuthority = l.Addr().String()
		env = append(env, "GLITCHDECK_DEMO_TLS=https://"+l.Addr().String())
	}
	listenerAddr := listener.Addr().String()
	proxyURL := "http://" + listenerAddr
	publicURL := proxyURL
	if o.ProxyAuth {
		var token [24]byte
		if _, err = rand.Read(token[:]); err != nil {
			return finish(3, "PROXY_START_FAILED", err)
		}
		opts.ProxyAuth = hex.EncodeToString(token[:])
		proxyURL = "http://glitchdeck:" + opts.ProxyAuth + "@" + listenerAddr
	}
	serveProxy, err := o.prepareProxy(p, listener, opts, t)
	if err != nil {
		return finish(2, "USAGE_ERROR", err)
	}
	authorizeReplayListener := func(w http.ResponseWriter, r *http.Request) bool {
		bind, _ := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
		if bind == nil || !localweb.Allowed(r, bind.String()) {
			http.Error(w, "untrusted proxy host or origin", http.StatusForbidden)
			return false
		}
		return true
	}
	childTarget := target
	if replay && parsed != nil {
		physical, listenErr := listen("tcp", "127.0.0.1:0")
		if listenErr != nil {
			return finish(3, "PROXY_START_FAILED", listenErr)
		}
		defer physical.Close()
		handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !authorizeReplayListener(w, r) {
				return
			}
			*r = *proxy.WithReplayListenerOrigin(r, parsed.Scheme+"://"+targetPhysical)
			p.ServeHTTP(w, r)
		})
		server := &http.Server{Handler: handler}
		defer server.Close()
		targetPhysical = physical.Addr().String()
		childTarget = parsed.Scheme + "://" + targetPhysical + parsed.EscapedPath()
		if parsed.Scheme == "https" {
			cert, certErr := tlsmitm.NewMinter(opts.CA, 1, 0).For("127.0.0.1")
			if certErr != nil {
				return finish(3, "CA_ERROR", certErr)
			}
			server.TLSConfig = &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS12}
			serveReplay = append(serveReplay, func() { server.ServeTLS(physical, "", "") })
		} else {
			serveReplay = append(serveReplay, func() { server.Serve(physical) })
		}
	}
	if replay && recordTarget == "demo" && opts.CA != nil {
		physical, listenErr := listen("tcp", "127.0.0.1:0")
		if listenErr != nil {
			return finish(3, "PROXY_START_FAILED", listenErr)
		}
		defer physical.Close()
		demoTLSPhysical = physical.Addr().String()
		cert, certErr := tlsmitm.NewMinter(opts.CA, 1, 0).For("127.0.0.1")
		if certErr != nil {
			return finish(3, "CA_ERROR", certErr)
		}
		server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !authorizeReplayListener(w, r) {
				return
			}
			*r = *proxy.WithReplayListenerOrigin(r, "https://"+demoTLSPhysical)
			p.ServeHTTP(w, r)
		}), TLSConfig: &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS12}}
		defer server.Close()
		serveReplay = append(serveReplay, func() { server.ServeTLS(physical, "", "") })
		env = append(env, "GLITCHDECK_DEMO_TLS=https://"+demoTLSPhysical)
	}
	e.Exec.ProxyURL, e.Exec.LeakedPIDs = publicURL, []int{}
	if o.Mode == "record" {
		recording = ui.NewRecorder()
		recording.SetCassetteMetadata(recordTarget, t.IgnoreJSONPaths)
		if recordTarget == "demo" && parsed != nil {
			recording.SetDemoHTTPAuthority(parsed.Host)
		}
		if demoTLSAuthority != "" {
			recording.SetDemoTLSAuthority(demoTLSAuthority)
		}
		recording.Start(p)
		defer recording.Stop()
	}
	if o.UI != "" {
		host, _, bindErr := net.SplitHostPort(o.UI)
		if bindErr != nil || host != "localhost" && !net.ParseIP(host).IsLoopback() {
			return finish(2, "TARGET_INVALID", fmt.Errorf("UI listener must be loopback"))
		}
		l, listenErr := listen("tcp", o.UI)
		if listenErr != nil {
			return finish(3, "PROXY_START_FAILED", listenErr)
		}
		defer l.Close()
		demoURL := ""
		if demoHandler != nil {
			demoURL = target
		}
		e.Exec.UIURL = "http://" + l.Addr().String()
		server := &http.Server{Handler: ui.New(p, bus, ui.Options{Target: target, Listen: listener.Addr().String(), UI: l.Addr().String(), DemoURL: demoURL, ProxyAuth: opts.ProxyAuth, Recording: recording, IgnoreJSONPaths: t.IgnoreJSONPaths, BlockLiveSigning: !signingEnabled})}
		serveReplay = append(serveReplay, func() { server.Serve(l) })
		defer server.Close()
	}
	scheduleStart = time.Now()
	for _, serve := range serveReplay {
		go serve()
	}
	scheduleCtx, stopSchedule := context.WithCancel(ctx)
	defer stopSchedule()
	for _, change := range t.ConfigChanges {
		if change.AtMS == nil {
			continue
		}
		at := *change.AtMS
		go func() {
			timer := time.NewTimer(time.Until(scheduleStart.Add(time.Duration(at) * time.Millisecond)))
			defer timer.Stop()
			select {
			case <-timer.C:
				applyChanges(0)
			case <-scheduleCtx.Done():
			}
		}()
	}
	go serveProxy()
	noProxy := listenerAddr
	if o.DetachStdio || replay {
		e.Exec.NoProxy = listenerAddr
		if o.inheritedBypass("NO_PROXY") != "" || o.inheritedBypass("no_proxy") != "" {
			warn("no_proxy: ignored inherited bypass entries")
		}
	} else {
		var dropped []string
		noProxy, dropped = mergeNoProxy(o.inheritedBypass("NO_PROXY"), o.inheritedBypass("no_proxy"), o.NoProxy, listenerAddr, parsed)
		safeTarget := "(forward-only)"
		if parsed != nil {
			safeTarget = "(unreported)"
			if authority := publicTargetAuthority(parsed, false); authority != "" {
				safeTarget = parsed.Scheme + "://" + authority
			}
		}
		e.Exec.NoProxy, e.Exec.NoProxyDropped = reportNoProxy(noProxy), dropped
		for _, entry := range dropped {
			sensitive := liveReportSigning()
			if signing.MatchesCredential(safeTarget) || sensitive.Matches(entry) || sensitive.Matches(safeTarget) || parsed != nil && (signing.MatchesCredential(parsed.Host) || sensitive.Matches(parsed.Host)) {
				warn("no_proxy: dropped inherited bypass entry for target")
			} else {
				warn(fmt.Sprintf("no_proxy: dropped %q from inherited NO_PROXY; it would bypass glitchdeck for target %s (pass --no-proxy %s to keep it)", entry, safeTarget, entry))
			}
		}
	}
	env = append(env, "GLITCHDECK_PROXY_URL="+proxyURL, "GLITCHDECK_TARGET="+childTarget, "HTTP_PROXY="+proxyURL, "http_proxy="+proxyURL, "HTTPS_PROXY="+proxyURL, "https_proxy="+proxyURL, "NO_PROXY="+noProxy, "no_proxy="+noProxy, "NODE_USE_ENV_PROXY=1")
	if e.Exec.UIURL != "" {
		env = append(env, "GLITCHDECK_UI_URL="+e.Exec.UIURL)
	}
	childCtx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	cmd := exec.CommandContext(childCtx, o.Command[0], o.Command[1:]...)
	cmd.Dir = o.Dir
	if o.DetachStdio {
		cmd.Env = cmd.Environ()
	} else {
		cmd.Env = os.Environ()
		cmd.Stdin = os.Stdin
	}
	cmd.Env = o.childEnvironment(cmd.Env, replay)
	cmd.Env = append(cmd.Env, env...)
	limit := o.TailBytes
	if limit <= 0 {
		limit = 4096
	}
	stdout := tail{limit: limit, boundUTF8: o.DetachStdio, countOnly: signingEnabled}
	stderr := stdout
	if signingEnabled {
		// A receiver or sender can print signatures or its inherited test secret.
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
	} else if o.Mode == "record" && !o.DetachStdio {
		cmd.Stdout = &stdout
		if !o.JSON {
			cmd.Stdout = io.MultiWriter(os.Stdout, &stdout)
		}
		cmd.Stderr = io.MultiWriter(os.Stderr, &stderr)
	} else if o.JSON || o.ProxyAuth || o.DetachStdio {
		cmd.Stdout = &stdout
		cmd.Stderr = &stderr
	} else {
		cmd.Stdout = io.MultiWriter(os.Stdout, &stdout)
		cmd.Stderr = io.MultiWriter(os.Stderr, &stderr)
	}
	var stdoutHeader, stderrHeader tailHeader
	stdout.evictedHeader, stderr.evictedHeader = &stdoutHeader, &stderrHeader
	if err = setupProcess(cmd, o.Grace); err != nil {
		return finish(3, "PROCESS_SETUP_FAILED", err)
	}
	var reportReader, reportWriter *os.File
	var detached *detachedHelper
	if o.DetachStdio {
		detached, err = isolateDetachedProcess(cmd, o.Grace)
		if detached != nil {
			defer detached.close()
			reportReader = detached.reportReader
		}
	} else {
		reportReader, reportWriter, err = isolateProcess(cmd, o.Grace)
		if reportReader != nil {
			defer reportReader.Close()
		}
	}
	if err != nil {
		return finish(3, "PROCESS_SETUP_FAILED", err)
	}
	ready := make(chan struct{})
	authorized := false
	if reportReader != nil {
		cancelProcess := cmd.Cancel
		cmd.Cancel = func() error {
			<-ready
			if detached != nil && !authorized {
				return cmd.Process.Kill()
			}
			return cancelProcess()
		}
	}
	var startSignals func(*exec.Cmd)
	if !o.DetachStdio {
		relayGrace := o.Grace
		if reportReader != nil {
			relayGrace = 0
		}
		var stopSignals func()
		startSignals, stopSignals = forwardSignals(relayGrace)
		defer stopSignals()
	}
	err = cmd.Start()
	if detached != nil {
		detached.afterStart()
	}
	if reportWriter != nil {
		_ = reportWriter.Close()
	}
	if err != nil {
		close(ready)
	}
	if err != nil {
		code := 125
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
			code = 127
		} else if errors.Is(err, os.ErrPermission) {
			code = 126
		}
		if code == 127 && !strings.ContainsRune(o.Command[0], os.PathSeparator) {
			for _, dir := range filepath.SplitList(os.Getenv("PATH")) {
				if dir == "" {
					dir = "."
				}
				info, statErr := os.Stat(filepath.Join(dir, o.Command[0]))
				if statErr == nil && !info.IsDir() && info.Mode().Perm()&0111 == 0 {
					code = 126
					break
				}
			}
		}
		return finish(code, "EXEC_SPAWN_FAILED", err)
	}
	e.Exec.PID = cmd.Process.Pid
	var helperOutput *bufio.Reader
	if reportReader != nil {
		helperOutput = bufio.NewReader(reportReader)
	}
	if detached != nil {
		err = detached.authorize(childCtx, helperOutput)
		authorized = err == nil
		close(ready)
		var pid int
		if authorized {
			pid, err = detached.readPID(childCtx, helperOutput)
		}
		if err != nil {
			timedOut := errors.Is(childCtx.Err(), context.DeadlineExceeded)
			cancel()
			_ = cmd.Wait()
			if timedOut {
				e.Exec.TimedOut = true
				return finish(124, "TIMEOUT", context.DeadlineExceeded)
			}
			return finish(3, "PROCESS_SETUP_FAILED", err)
		}
		if pid > 0 {
			e.Exec.PID = pid
		}
	} else {
		if helperOutput != nil {
			line, _ := helperOutput.ReadString('\n')
			if pid, err := strconv.Atoi(strings.TrimSpace(line)); err == nil && pid > 0 {
				e.Exec.PID = pid
			}
		}
		close(ready)
	}
	if startSignals != nil {
		startSignals(cmd)
	}
	waitErr := cmd.Wait()
	timedOut := waitErr != nil && errors.Is(childCtx.Err(), context.DeadlineExceeded)
	leaked := cleanupProcess(cmd, o.Grace)
	var helper helperReport
	if reportReader != nil {
		if err := json.NewDecoder(helperOutput).Decode(&helper); err != nil {
			return finish(3, "PROCESS_CLEANUP_FAILED", fmt.Errorf("missing process cleanup result: %w", err))
		}
		leaked = helper.Leaked
	}
	if helper.SpawnCode != 0 {
		return finish(helper.SpawnCode, "EXEC_SPAWN_FAILED", errors.New(helper.SpawnError))
	}
	if len(leaked) > 0 {
		e.Exec.LeakedPIDs = leaked
	}
	e.Exec.StdoutTail, e.Exec.StderrTail = stdout.String(), stderr.String()
	e.Exec.StdoutBytes, e.Exec.StderrBytes = stdout.total, stderr.total
	e.Exec.StdoutTruncated = stdout.total > int64(limit) || stdout.clipped || signingEnabled && stdout.total != 0
	e.Exec.StderrTruncated = stderr.total > int64(limit) || stderr.clipped || signingEnabled && stderr.total != 0
	if opts.ProxyAuth != "" {
		mask := func(text string) string {
			text = strings.ReplaceAll(text, proxyURL, publicURL)
			return strings.ReplaceAll(text, opts.ProxyAuth, "[redacted]")
		}
		e.Exec.StdoutTail, e.Exec.StderrTail = mask(e.Exec.StdoutTail), mask(e.Exec.StderrTail)
		if !o.JSON && !o.DetachStdio && recording == nil {
			terminal := *e.Exec
			terminal.StdoutTail, terminal.StderrTail = mask(stdout.render(false)), mask(stderr.render(false))
			sensitive := liveReportSigning()
			terminal.screenSigningTails(sensitive)
			e.Exec.screenSigningTails(sensitive)
			fmt.Fprintln(os.Stdout, terminal.StdoutTail)
			fmt.Fprintln(os.Stderr, terminal.StderrTail)
		}
	}
	e.Exec.stdoutBoundaryVerified = e.Exec.StdoutTruncated && stdout.boundaryVerified()
	e.Exec.stderrBoundaryVerified = e.Exec.StderrTruncated && stderr.boundaryVerified()
	if cmd.ProcessState != nil {
		e.Exec.ExitCode = cmd.ProcessState.ExitCode()
	}
	httpTape := t
	httpTape.Assertions = nil
	proxyAssertions := false
	for _, a := range t.Assertions {
		if a.HTTPGet != "" {
			httpTape.Assertions = append(httpTape.Assertions, a)
			proxyAssertions = proxyAssertions || !a.Direct
		}
	}
	assertCtx := ctx
	var limits *assertionLimits
	if o.DetachStdio {
		assertCtx = childCtx
		limits = &assertionLimits{remaining: 64 << 10, dial: p.DialContext}
	}
	drainCtx, cancelDrain := context.WithTimeout(context.Background(), o.Grace)
	defer cancelDrain()
	waitErr = p.Drain(drainCtx)
	// TrafficStats snapshots counters and denied hosts together, even on timeout.
	childStats := p.TrafficStats()
	childFaults := p.AppliedFaults()
	var httpResults []tape.Result
	if waitErr == nil {
		probeURL, probePassword := "", ""
		if proxyAssertions {
			var stop func()
			probeURL, probePassword, stop, waitErr = startAssertionProxy(p, opts.ProxyAuth)
			if stop != nil {
				defer stop()
			}
		}
		if waitErr == nil {
			httpResults = assertions(assertCtx, httpTape, probeURL, target, probePassword, nil, limits, liveReportSigning, opts.UpstreamCA)
			if o.DetachStdio {
				waitCtx, cancelWait := context.WithTimeout(assertCtx, o.Grace)
				waitErr = p.Wait(waitCtx)
				cancelWait()
			} else {
				waitErr = p.Wait(drainCtx)
			}
		}
	}
	if recording != nil {
		recording.Stop()
		if err := writeRecording(recording, p, t, o); err != nil {
			var blocked *tape.ExportBlockedError
			if errors.As(err, &blocked) {
				safeRecordMessage = blocked.Error()
				e = NewEnvelope("exec", "", "")
				e.Target = nil
				return finish(2, "EXPORT_BLOCKED", blocked)
			}
			return finish(3, "TAPE_IO", err)
		}
		// Child output is untrusted even when the tape was successfully redacted.
	}
	e.Summary.RequestsTotal = p.RequestsTotal()
	e.SetAppliedFaults(p.AppliedFaults())
	e.FrameErrors, e.FrameErrorsOmitted = frameErrors.Snapshot()
	sensitive := liveReportSigning()
	e.Exec.TLSHandshakeFailureCount, e.Exec.TLSHandshakeFailures = tlsFailures.snapshot(sensitive)
	e.Exec.TLSHandshakeFailuresOmitted = e.Exec.TLSHandshakeFailureCount - uint64(len(e.Exec.TLSHandshakeFailures))
	if sensitive.Active() {
		childStats.EgressDeniedHosts = slices.DeleteFunc(childStats.EgressDeniedHosts, sensitive.Matches)
	}
	e.Exec.Traffic = childStats
	deniedList := strings.Join(childStats.EgressDeniedHosts, ", ")
	if deniedList != "" {
		warn(fmt.Sprintf("warning: egress denied %d (hosts: %s)", childStats.EgressDenied, deniedList))
	}
	var cassetteErr *proxy.CassetteError
	if replay && errors.As(p.CassetteFailure(), &cassetteErr) {
		e.Diff = append(e.Diff, cassetteErr.Error())
	}
	if len(leaked) > 0 {
		return finish(3, "LEAKED_PIDS", fmt.Errorf("child processes remain: %v", leaked))
	}
	if timedOut || o.DetachStdio && errors.Is(childCtx.Err(), context.DeadlineExceeded) {
		e.Exec.TimedOut = true
		return finish(124, "TIMEOUT", context.DeadlineExceeded)
	}
	if waitErr != nil {
		return finish(3, "PROXY_WAIT_FAILED", waitErr)
	}
	if cassetteErr != nil {
		return finish(1, cassetteErr.Kind, cassetteErr)
	}
	protocolTape := t
	protocolTape.Assertions = nil
	for _, a := range t.Assertions {
		if a.HTTPGet == "" {
			protocolTape.Assertions = append(protocolTape.Assertions, a)
		}
	}
	results := append(httpResults, assertions(assertCtx, protocolTape, "", target, "", evidence.history(), limits, liveReportSigning)...)
	if o.DetachStdio && errors.Is(childCtx.Err(), context.DeadlineExceeded) {
		e.Exec.TimedOut = true
		return finish(124, "TIMEOUT", context.DeadlineExceeded)
	}
	e.SetResults(results)
	if limits != nil && limits.omitted != 0 {
		e.Diff = append(e.Diff, fmt.Sprintf("diagnostics omitted for %d assertions", limits.omitted))
	}
	failed := e.Summary.AssertionsFailed > 0
	if childStats.ReverseDialFailed > 0 {
		targetHost := ""
		if authority := publicTargetAuthority(parsed, true); authority != "" {
			targetHost = " " + authority
		}
		e.Diff = append(e.Diff, fmt.Sprintf("target%s unreachable: is your app running / is the port right? (%d dial failure(s))", targetHost, childStats.ReverseDialFailed))
		failed = true
	}
	innerOK := childStats.InnerUsable > 0
	tlsOnly := childStats.TLSRejected > 0 && !innerOK && childStats.PassthroughOK+childStats.BlindOK == 0
	// Denied replicas are report evidence, not a new denied-only verdict input.
	deniedOnly := childStats.EgressDenied > childStats.ReplayAdmissionDenied && !innerOK && childStats.InterceptedOK+childStats.PassthroughOK+childStats.BlindOK == 0
	tlsHosts := hosts.tlsList(sensitive)
	if opts.ProxyAuth != "" {
		tlsHosts = strings.ReplaceAll(tlsHosts, opts.ProxyAuth, "[redacted]")
	}
	if childStats.TLSRejected > 0 && innerOK {
		warn(fmt.Sprintf("warning: tls_rejected: %d handshake(s) failed for hosts %s", childStats.TLSRejected, tlsHosts))
	}
	if t.Expect.FailOnDeniedOnly && childStats.DeniedOnly() {
		if o.Mode == "record" {
			hosts, err := tape.PrepareExport(tape.Tape{UpstreamAllow: childStats.EgressDeniedHosts}, true)
			if err == nil {
				names := lowerAWSKeyID.ReplaceAllString(strings.Join(hosts.UpstreamAllow, ", "), "REDACTED")
				safeRecordMessage = "all intercepted requests were egress denied (hosts: " + names + ")"
			}
			return finish(1, "egress_denied_only", errors.New("all intercepted requests were egress denied"))
		}
		e.Diff = append(e.Diff, fmt.Sprintf("egress_denied_only: all intercepted requests were egress denied (hosts: %s)", deniedList))
		failed = true
	} else if !o.AllowZeroTraffic {
		if tlsOnly {
			line := fmt.Sprintf("tls_rejected_only: %d CONNECT tunnel(s) reached glitchdeck but the client rejected the interception certificate (hosts: %s); trust $GLITCHDECK_CA_CERT in the client, or add pinned hosts to --tls-passthrough", childStats.TLSRejected, tlsHosts)
			e.Diff = append(e.Diff, strings.Join(append([]string{line}, hint(o, o.Command, parsed, childStats)...), "; "))
			failed = true
		} else if deniedOnly {
			e.Diff = append(e.Diff, fmt.Sprintf("egress_denied_only: %d request(s) blocked by upstream egress policy (hosts: %s); check the upstream allowlist (--upstream-allow or tape upstream_allow) and the listener's resolved-address policy", childStats.EgressDenied, deniedList))
			failed = true
		} else if childStats.RequestsTotal == 0 {
			line := "zero_traffic: no requests reached the proxy; check HTTP(S)_PROXY bypass (Go ignores proxies for localhost/127.0.0.1) and CA trust"
			e.Diff = append(e.Diff, strings.Join(append([]string{line}, hint(o, o.Command, parsed, childStats)...), "; "))
			failed = true
		} else if (childStats.InterceptedEmpty > 0 || childStats.InterceptedOK > 0 && childStats.InnerRequests == 0) && !innerOK && childStats.PassthroughOK+childStats.BlindOK == 0 {
			e.Diff = append(e.Diff, "no_usable_traffic: intercepted CONNECT closed without usable application traffic; check client proxy configuration and CA trust")
			failed = true
		} else if !slices.ContainsFunc(childFaults, func(f proxy.AppliedFault) bool { return f.Count != 0 }) && len(t.Rules)+len(t.ConfigChanges) != 0 {
			rules := make(map[string]bool)
			for _, rule := range t.Rules {
				if rule.Enabled {
					rules[rule.ID] = true
				}
			}
			for _, change := range t.ConfigChanges {
				for _, rule := range change.Rules {
					if rule.Enabled {
						rules[rule.ID] = true
					}
				}
			}
			for _, x := range t.Expect.Faults {
				if (x.MinApplied != nil && *x.MinApplied == 0) || (x.MinApplied == nil && x.MaxApplied != nil) {
					delete(rules, x.Rule)
				}
			}
			if len(rules) > 0 {
				e.Diff = append(e.Diff, "zero_faults: no faults triggered; check rule matching, proxy bypass and CA trust")
				failed = true
			}
		}
	}
	var childCounts map[string]uint64
	if len(t.Expect.Faults) != 0 {
		liveReportSigning()
		childCounts = make(map[string]uint64, len(childFaults))
		for _, f := range childFaults {
			childCounts[f.RuleID] += f.Count
		}
	}
	for _, x := range t.Expect.Faults {
		n := childCounts[x.Rule]
		name := "[redacted]"
		if !proxy.UnsafeFaultLabel(&reportSigning, x.Rule) {
			name = "fault " + x.Rule
		}
		result := tape.Result{Name: name, Failures: []string{}}
		if x.MinApplied != nil && n < *x.MinApplied || x.MaxApplied != nil && n > *x.MaxApplied {
			failed = true
			result.Failures = append(result.Failures, fmt.Sprintf("applied count %d outside expected range", n))
		}
		e.SetResults([]tape.Result{result})
	}
	expected := t.Expect.ChildExit
	if expected == nil {
		expected = 0
	}
	matched := e.Exec.ExitCode == 0
	switch v := expected.(type) {
	case int:
		matched = e.Exec.ExitCode == v
	case string:
		if v == "any" {
			matched = true
		} else if v == "nonzero" {
			matched = e.Exec.ExitCode != 0
		} else if n, x := strconv.Atoi(v); x == nil {
			matched = e.Exec.ExitCode == n
		}
	}
	if !matched {
		e.Diff = append(e.Diff, fmt.Sprintf("child_exit: expected %v, got %d", expected, e.Exec.ExitCode))
	}
	if !matched || failed {
		return finish(1, "", nil)
	}
	return finish(0, "", nil)
}

func (x *Exec) screenSigningTails(sensitive *signing.Sensitive) {
	if !sensitive.Active() {
		return
	}
	if x.StdoutTruncated || sensitive.Matches(x.StdoutTail) {
		x.StdoutTail, x.StdoutTruncated = "", x.StdoutBytes != 0
	}
	if x.StderrTruncated || sensitive.Matches(x.StderrTail) {
		x.StderrTail, x.StderrTruncated = "", x.StderrBytes != 0
	}
}

func unsafeTapePath(path string, sensitive *signing.Sensitive) bool {
	if signing.MatchesCredential(path) {
		return true
	}
	var scratch [3 << 10]byte
	for candidate := range strings.FieldsFuncSeq(path, func(r rune) bool { return r == '/' || r == '\\' || r == '.' }) {
		if len(candidate) > 4<<10 {
			return true
		}
		encoding := base64.RawStdEncoding
		if strings.ContainsAny(candidate, "-_") {
			encoding = base64.RawURLEncoding
		}
		if strings.HasSuffix(candidate, "=") {
			encoding = encoding.WithPadding(base64.StdPadding)
		}
		n, err := encoding.Decode(scratch[:], []byte(candidate))
		if err == nil {
			decoded := string(scratch[:n])
			if signing.MatchesCredential(decoded) || sensitive != nil && sensitive.Matches(decoded) {
				return true
			}
		}
	}
	return false
}

func (e *Envelope) screenAssertionNames(sensitive *signing.Sensitive) {
	var unsafeNames map[int]map[string]struct{}
	maxName := 0
	for i := range e.Assertions {
		a := &e.Assertions[i]
		name := tape.ScreenAssertionName(a.Name)
		if name == a.Name && sensitive.Active() && proxy.UnsafeFaultLabel(sensitive, name) {
			name = "[redacted]"
		}
		if name != a.Name {
			n := len(a.Name)
			if unsafeNames == nil {
				unsafeNames = make(map[int]map[string]struct{})
			}
			if unsafeNames[n] == nil {
				unsafeNames[n] = make(map[string]struct{})
			}
			unsafeNames[n][a.Name] = struct{}{}
			maxName = max(maxName, n)
			a.Name = name
		}
	}
	if len(unsafeNames) == 0 {
		return
	}
	for i, line := range e.Diff {
		match := -1
		prefix := line[:min(len(line), maxName+2)]
		for start := 0; start < len(prefix); {
			next := strings.Index(prefix[start:], ": ")
			if next < 0 {
				break
			}
			end := start + next
			if _, ok := unsafeNames[end][line[:end]]; ok {
				match = end
			}
			start = end + 2
		}
		if match >= 0 {
			e.Diff[i] = "[redacted]" + line[match:]
		}
	}
}

func (e *Envelope) ScreenSigningOutput(sensitive *signing.Sensitive) {
	if unsafeTapePath(e.Tape, sensitive) {
		e.Tape = "[redacted]"
	}
	if e.Exec != nil {
		if e.Exec.StdoutTruncated && !e.Exec.stdoutBoundaryVerified || unsafeReportTail(e.Exec.StdoutTail) {
			e.Exec.StdoutTail, e.Exec.StdoutTruncated = "", e.Exec.StdoutBytes != 0
		}
		if e.Exec.StderrTruncated && !e.Exec.stderrBoundaryVerified || unsafeReportTail(e.Exec.StderrTail) {
			e.Exec.StderrTail, e.Exec.StderrTruncated = "", e.Exec.StderrBytes != 0
		}
		screenImportedTail(&e.Exec.StdoutTail, &e.Exec.StdoutTruncated, &e.Exec.stdoutBoundaryVerified)
		screenImportedTail(&e.Exec.StderrTail, &e.Exec.StderrTruncated, &e.Exec.stderrBoundaryVerified)
	}
	e.screenAssertionNames(sensitive)
	if !sensitive.Active() {
		return
	}
	const redacted = "[redacted]"
	safe := func(s string) string {
		if s != "" && sensitive.Matches(s) {
			return redacted
		}
		return s
	}
	screen := func(items []string) {
		for i, value := range items {
			items[i] = safe(value)
		}
	}
	screenCounts := func(counts map[string]uint64) {
		for value, count := range counts {
			if value != redacted && safe(value) == redacted {
				delete(counts, value)
				counts[redacted] += count
			}
		}
	}
	x := e.Exec
	if x != nil {
		x.screenSigningTails(sensitive)
		if slices.ContainsFunc(x.Cmd, sensitive.Matches) {
			x.Cmd = []string{}
		}
		screen(x.Warnings)
		screen(x.NoProxyDropped)
		screen(x.Traffic.EgressDeniedHosts)
		x.ProxyURL, x.UIURL, x.NoProxy = safe(x.ProxyURL), safe(x.UIURL), safe(x.NoProxy)
	}
	e.Tape = safe(e.Tape)
	if e.Target != nil {
		target := safe(*e.Target)
		e.Target = &target
	}
	for i := range e.Assertions {
		a := &e.Assertions[i]
		a.Name = safe(a.Name)
		screen(a.Failures)
	}
	for i := range e.FrameErrors {
		frame := &e.FrameErrors[i]
		frame.Detail = safe(frame.Detail)
	}
	screen(e.Diff)
	if detail, ok := e.Error.(map[string]string); ok {
		detail["message"] = safe(detail["message"])
	}
	for _, entry := range e.FaultsTriggered {
		fault, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		if id, ok := fault["rule_id"].(string); ok && proxy.UnsafeFaultLabel(sensitive, id) {
			fault["rule_id"] = redacted
		}
		if replays, ok := fault["replays"].(*proxy.ReplayStats); ok {
			screenCounts(replays.MissingSigningEnv)
			for _, mode := range replays.ByMode {
				screenCounts(mode.MissingSigningEnv)
			}
		}
	}
	screenCounts(e.SigningSecretMissing)
}

func startAssertionProxy(p *proxy.Proxy, proxyPassword string) (addr, password string, closeServer func(), err error) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", "", nil, err
	}
	password = rand.Text()
	probeAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("glitchdeck:"+password))
	proxyAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte("glitchdeck:"+proxyPassword))
	server := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Proxy-Authorization")), []byte(probeAuth)) != 1 {
			http.Error(w, "assertion proxy authentication required", http.StatusForbidden)
			return
		}
		r.Header.Del("Proxy-Authorization")
		if proxyPassword != "" {
			r.Header.Set("Proxy-Authorization", proxyAuth)
		}
		p.ServeProbeHTTP(w, r)
	})}
	go server.Serve(listener)
	return "http://" + listener.Addr().String(), password, func() {
		_ = server.Close()
		_ = listener.Close()
	}, nil
}

type tail struct {
	b                 []byte
	limit             int
	boundUTF8         bool
	countOnly         bool
	total             int64
	clipped           bool
	evictedAuth       tailAuth
	evictedPEM        tailPEM
	evictedJSON       tailJSON
	evictedHeader     *tailHeader
	evictedAssignment tailAssignment
}

var (
	privateKeyMarker   = regexp.MustCompile(`-----(BEGIN|END) ((?:[A-Z0-9 ]* )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----`)
	longPrivateKeyHead = regexp.MustCompile(`-----BEGIN [A-Z0-9 ]+-{0,4}$`)
)

type tailPEM struct {
	pending [512]byte
	n       int
	label   string
	unsafe  bool
	midLine bool
}

func (p *tailPEM) advance(data []byte) {
	for len(data) != 0 {
		if p.n == len(p.pending) {
			p.compact()
		}
		n := copy(p.pending[p.n:], data)
		p.n += n
		data = data[n:]
	}
}

func (p *tailPEM) compact() {
	if cut := p.n - len(p.pending)/2; cut > 0 {
		cut = p.scan(cut)
		p.midLine = p.pending[cut-1] != '\n'
		p.n = copy(p.pending[:], p.pending[cut:p.n])
	}
}

func (p *tailPEM) scan(cut int) int {
	data := p.pending[:p.n]
	i := 0
	for i < cut {
		m := privateKeyMarker.FindSubmatchIndex(data[i:])
		if m == nil || i+m[0] >= cut {
			break
		}
		from, to := i+m[0], i+m[1]
		standalone := (from == 0 && !p.midLine || from > 0 && data[from-1] == '\n') &&
			(bytes.HasPrefix(data[to:], []byte("\n")) || bytes.HasPrefix(data[to:], []byte("\r\n")))
		label := data[i+m[4] : i+m[5]]
		if data[i+m[2]] == 'B' {
			p.unsafe = p.unsafe || p.label != "" || !standalone
			p.label = string(label)
		} else if standalone && p.label != "" {
			p.unsafe = p.unsafe || p.label != string(label)
			p.label = ""
		}
		i = to
	}
	// shortcut: fail closed on overlong labels, extend lookahead only if a supported format needs it.
	if cut < p.n {
		if m := longPrivateKeyHead.FindIndex(data[i:]); m != nil && i+m[0] < cut {
			p.unsafe = true
		}
	}
	return max(i, cut)
}

func (p tailPEM) overlaps(prefix, retained []byte) bool {
	p.advance(prefix)
	p.compact()
	p.scan(p.n)
	if p.label != "" || p.unsafe {
		return true
	}
	cut := p.n
	p.n += copy(p.pending[p.n:], retained)
	p.scan(cut)
	return p.label != "" || p.unsafe
}

// Track authorization header prefixes across evicted chunks, including unbounded whitespace.
type tailAuth struct {
	word           string
	stage          uint8
	token          bool
	bearer         bool
	sawBasic       bool
	sawBearer      bool
	bearerBeforeCR bool
}

func (a *tailAuth) advance(p []byte) {
	if i := bytes.LastIndexByte(p, '\n'); i >= 0 {
		*a = tailAuth{}
		p = p[i+1:]
	}
	if a.sawBasic {
		return
	}
	for _, c := range p {
		if c == '\r' {
			// Retain the LF-scoped Basic lookback trigger used by terminal rendering.
			*a = tailAuth{bearerBeforeCR: a.sawBearer || a.bearerBeforeCR}
			continue
		}
		lower := c | 0x20
		switch {
		case a.stage == 2:
			if c == ' ' || c == '\t' {
				if !a.bearer {
					a.sawBasic = true
					return
				}
				a.sawBearer = true
			}
			a.stage, a.bearer = 0, false
		case a.word != "":
			if lower == a.word[0] {
				a.word = a.word[1:]
				if a.word == "" {
					a.stage++
				}
				goto next
			}
			if a.stage == 1 && a.word == "asic" && lower == 'e' {
				a.word = "arer"
				a.bearer = true
				goto next
			}
			a.word, a.stage, a.bearer = "", 0, false
		case a.stage == 1:
			if c == ' ' || c == '\t' {
				goto next
			}
			if lower == 'b' {
				a.word = "asic"
				goto next
			}
			a.stage = 0
		}
		if !a.token {
			switch lower {
			case 'a':
				a.word = "uthorization:"
			case 'p':
				a.word = "roxy-authorization:"
			}
		}
	next:
		a.token = lower >= 'a' && lower <= 'z' || c >= '0' && c <= '9' ||
			strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c))
	}
}

// Keep header and trace state across the tail's eviction boundary.
type tailHeader struct {
	name         [128]byte
	n            int
	spaced       bool
	sensitive    bool
	trace        bool
	continuation bool
	prefix       [80]byte
	prefixLen    int
}

func (h *tailHeader) scan(p []byte) {
	h.prefixLen += copy(h.prefix[h.prefixLen:], p)
	if h.sensitive {
		return
	}
	for _, c := range p {
		switch {
		case c == ':':
			// shortcut: withhold overlong field names rather than guessing their sensitivity.
			if h.n > len(h.name) || h.n != 0 && signing.SensitiveHeader(string(h.name[:h.n])) {
				h.sensitive = true
				return
			}
			h.n = 0
		case c == ' ' || c == '\t':
			h.spaced = true
		case c|0x20 >= 'a' && c|0x20 <= 'z' || c >= '0' && c <= '9' ||
			strings.ContainsRune("!#$%&'*+-.^_`|~", rune(c)):
			if h.spaced {
				h.n, h.spaced = 0, false
			}
			if h.n < len(h.name) {
				h.name[h.n] = c
			}
			h.n = min(h.n+1, len(h.name)+1)
		default:
			h.n = 0
		}
	}
}

func (h *tailHeader) finishLine() bool {
	rawPrefix := h.prefix[:h.prefixLen]
	folded := h.continuation && len(rawPrefix) > 0 && (rawPrefix[0] == ' ' || rawPrefix[0] == '\t')
	prefix := bytes.TrimLeft(rawPrefix, " \t")
	if len(prefix) >= 16 && prefix[2] == ':' && prefix[5] == ':' && prefix[8] == '.' {
		_, prefix, _ = bytes.Cut(prefix, []byte(" "))
		prefix = bytes.TrimLeft(prefix, " \t")
	}
	if len(prefix) != 0 && prefix[0] == '[' {
		if _, rest, ok := bytes.Cut(prefix, []byte("] ")); ok {
			prefix = rest
		}
	}
	if bytes.HasPrefix(prefix, []byte("< ")) || bytes.HasPrefix(prefix, []byte("> ")) {
		prefix = prefix[2:]
		folded = folded || h.continuation && len(prefix) > 0 && (prefix[0] == ' ' || prefix[0] == '\t')
	}
	trace := bytes.HasPrefix(prefix, []byte("<= Recv header,")) || bytes.HasPrefix(prefix, []byte("=> Send header,"))
	continuation := false
	if offset, _, ok := bytes.Cut(prefix, []byte(": ")); ok && len(offset) >= 4 && len(offset) <= 16 {
		if n, err := strconv.ParseUint(string(offset), 16, 64); err == nil {
			trace = h.trace
			continuation = h.sensitive || n != 0 && h.continuation
		}
	}
	sensitive := h.sensitive || trace || continuation || folded
	*h = tailHeader{trace: trace, continuation: sensitive}
	return sensitive
}

func (h *tailHeader) advance(p []byte) {
	for len(p) != 0 {
		line, rest, found := bytes.Cut(p, []byte{'\n'})
		h.scan(line)
		if !found {
			return
		}
		h.finishLine()
		p = rest
	}
}

func screenReportLines(h *tailHeader, a tailAssignment, b []byte) ([]byte, bool) {
	var screened []byte
	clipped := false
	keep := b
	for len(b) != 0 {
		line, rest, _ := bytes.Cut(b, []byte{'\n'})
		header := false
		if h != nil {
			h.scan(line)
			header = h.finishLine()
		}
		a.scan(line)
		if a.finishLine() || header {
			screened = append(screened, keep[:len(keep)-len(b)]...)
			keep = rest
			clipped = true
		}
		b = rest
	}
	if screened == nil {
		return keep, clipped
	}
	return append(screened, keep...), clipped
}

func screenImportedHeaders(text *string, truncated, boundaryVerified *bool) {
	if clean, clipped := screenReportLines(&tailHeader{}, tailAssignment{}, []byte(*text)); clipped {
		*text, *truncated, *boundaryVerified = strings.TrimSpace(string(clean)), true, true
	}
}

func (t *tail) Write(p []byte) (int, error) {
	n := len(p)
	t.total += int64(n)
	if t.countOnly {
		return n, nil
	}
	if t.limit <= 0 {
		t.limit = 4096
	}
	if t.b == nil {
		t.b = make([]byte, 0, max(2*t.limit, t.limit+512))
	}
	window := cap(t.b)
	if len(p) >= window {
		t.evictedAuth.advance(t.b)
		t.evictedPEM.advance(t.b)
		t.evictedJSON.advance(t.b)
		t.evictedJSON.advance(p[:len(p)-window])
		t.evictedPEM.advance(p[:len(p)-window])
		t.evictedAuth.advance(p[:len(p)-window])
		t.evictedAssignment.advance(t.b)
		t.evictedAssignment.advance(p[:len(p)-window])
		if t.evictedHeader != nil {
			t.evictedHeader.advance(t.b)
			t.evictedHeader.advance(p[:len(p)-window])
		}
		t.b = append(t.b[:0], p[len(p)-window:]...)
		return n, nil
	}
	if drop := len(t.b) + len(p) - window; drop > 0 {
		t.evictedAuth.advance(t.b[:drop])
		t.evictedPEM.advance(t.b[:drop])
		t.evictedJSON.advance(t.b[:drop])
		t.evictedAssignment.advance(t.b[:drop])
		if t.evictedHeader != nil {
			t.evictedHeader.advance(t.b[:drop])
		}
		t.b = t.b[:copy(t.b, t.b[drop:])]
	}
	t.b = append(t.b, p...)
	return n, nil
}

func unsafeReportTail(text string) bool {
	return signing.MatchesCredential(text) || signing.MatchesBearerHeader(text)
}

func (t *tail) boundaryVerified() bool {
	return (len(t.b)-t.limit >= 512 || int64(len(t.b)) == t.total) &&
		!unsafeReportTail(string(t.b))
}

func (t *tail) String() string {
	return t.render(true)
}

func (t *tail) render(screenBearer bool) string {
	start := max(0, len(t.b)-t.limit)
	if start > 0 && t.evictedPEM.overlaps(t.b[:start], t.b[start:]) {
		return ""
	}
	b := t.b
	if auth := t.evictedAuth; auth.stage != 0 || auth.word != "" || auth.sawBasic || auth.sawBearer || auth.bearerBeforeCR {
		first, rest, _ := bytes.Cut(b, []byte{'\n'})
		end := len(first)
		if screenBearer {
			if i := bytes.IndexByte(first, '\r'); i >= 0 {
				end = i
			}
		}
		auth.advance(first[:end])
		bearer := auth.sawBearer
		auth.advance(first[end:])
		if auth.sawBasic {
			b = rest
		} else if screenBearer && bearer {
			b = b[min(end+1, len(b)):]
		}
	}
	if len(b) > t.limit {
		b = b[len(b)-t.limit:]
	}
	offset := len(t.b) - len(b)
	if screenBearer {
		j, a := t.evictedJSON, t.evictedAssignment
		j.advance(t.b[:offset])
		a.advance(t.b[:offset])
		var h *tailHeader
		if t.evictedHeader != nil {
			state := *t.evictedHeader
			state.advance(t.b[:offset])
			h = &state
		}
		var clipped bool
		b, clipped = screenReportJSON(j, a, b)
		t.clipped = t.clipped || clipped
		b, clipped = screenReportLines(h, a, b)
		t.clipped = t.clipped || clipped
	}
	if !utf8.Valid(b) {
		b = bytes.ToValidUTF8(b, []byte("�"))
		if t.boundUTF8 && len(b) > t.limit {
			t.clipped = true
			b = b[len(b)-t.limit:]
			for len(b) != 0 && !utf8.RuneStart(b[0]) {
				b = b[1:]
			}
		}
	}
	return strings.TrimSpace(string(b))
}
