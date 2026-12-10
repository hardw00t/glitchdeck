package main

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/hardw00t/glitchdeck/internal/cli"
	"github.com/hardw00t/glitchdeck/internal/demo"
	"github.com/hardw00t/glitchdeck/internal/execrun"
	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/tape"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
	"github.com/hardw00t/glitchdeck/internal/tlsmitm"
	"github.com/hardw00t/glitchdeck/internal/ui"
)

func main() { os.Exit(run(os.Args[1:])) }

const usage = "usage: glitchdeck demo|proxy|test|exec|mcp|ca|report|validate|version"

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, usage)
		return 2
	}
	switch args[0] {
	case "help", "-h", "--help":
		fmt.Fprintln(os.Stdout, usage)
		return 0
	case "validate":
		return validateCommand(args[1:])
	case "demo":
		return serve(args[1:], true)
	case "proxy":
		return serve(args[1:], false)
	case "test":
		return testTape(args[1:])
	case "exec":
		return execCommand(args[1:])
	case "mcp":
		return mcpCommand(args[1:])
	case "ca":
		return caCommand(args[1:])
	case "version", "--version", "-v":
		return versionCommand(args[1:])
	case "report":
		return reportCommand(args[1:])
	default:
		fmt.Fprintln(os.Stderr, "unknown command:", args[0])
		return 2
	}
}

// Check for help before parsing so it also works after positional arguments.
func showCommandHelp(f *flag.FlagSet, args []string, usage string) bool {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		name, ok := strings.CutPrefix(arg, "-")
		if !ok {
			continue
		}
		name, _, assigned := strings.Cut(strings.TrimPrefix(name, "-"), "=")
		if name == "h" || name == "help" {
			f.SetOutput(os.Stdout)
			f.Usage = func() {
				fmt.Fprintln(f.Output(), usage)
				f.PrintDefaults()
			}
			return f.Parse(args[i:i+1]) == flag.ErrHelp
		}
		if option := f.Lookup(name); !assigned && option != nil {
			if b, ok := option.Value.(interface{ IsBoolFlag() bool }); !ok || !b.IsBoolFlag() {
				if i+1 < len(args) && args[i+1] == "--" {
					break
				}
				i++
			}
		}
	}
	return false
}

func requestsMode(f *flag.FlagSet, args []string, mode string) bool {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		if len(arg) < 2 || arg[0] != '-' {
			continue
		}
		name, value, assigned := strings.Cut(strings.TrimPrefix(arg[1:], "-"), "=")
		if !assigned {
			if option := f.Lookup(name); option != nil && i+1 < len(args) {
				if b, ok := option.Value.(interface{ IsBoolFlag() bool }); !ok || !b.IsBoolFlag() {
					i++
					value = args[i]
				}
			}
		}
		if name == "mode" && value == mode {
			return true
		}
	}
	return false
}

func testTape(args []string) int {
	f := flag.NewFlagSet("test", flag.ContinueOnError)
	wantJSON := cli.JSONRequested(args)
	f.SetOutput(io.Discard)
	target := f.String("target", "", "override target")
	timeout := f.Duration("timeout", 30*time.Second, "run timeout")
	asJSON := f.Bool("json", false, "JSON output")
	report := f.String("report", "", "write JSON report")
	tlsEnabled := f.Bool("tls", false, "enable TLS")
	caDir := f.String("ca-dir", "", "CA directory")
	mode := f.String("mode", "passthrough", "passthrough or replay")
	const testUsage = "usage: glitchdeck test [flags] tape.yaml"
	if showCommandHelp(f, args, testUsage) {
		return 0
	}
	flags, files := cli.SplitArgs(args, "target", "timeout", "report", "ca-dir", "mode")
	filename := ""
	if len(files) == 1 {
		filename = files[0]
	}
	version := 0
	var runReport tape.RunReport
	var registry signing.Sensitive
	registryReady := false
	sensitive := func(value string) bool {
		return tape.SensitiveLabel(&registry, value) || tape.SensitiveLabel(runReport.SigningSensitive(), value)
	}
	screenError := func(err error) error {
		var pathErr *os.PathError
		var linkErr *os.LinkError
		if !registryReady && (errors.As(err, &pathErr) || errors.As(err, &linkErr)) {
			return errors.New("tape setup failed")
		}
		if tape.SensitiveError(&registry, err.Error()) || tape.SensitiveError(runReport.SigningSensitive(), err.Error()) {
			return errors.New("invalid tape: [redacted]")
		}
		return err
	}
	screenEnvelope := func(e *execrun.Envelope, originalTarget string) {
		e.ScreenSigningOutput(&registry)
		e.ScreenSigningOutput(runReport.SigningSensitive())
		if sensitive(e.Tape) {
			e.Tape = "[redacted]"
		}
		u, _ := url.Parse(originalTarget)
		if e.Target != nil && (sensitive(*e.Target) || u != nil && sensitive(u.Host)) {
			redacted := "[redacted]"
			e.Target = &redacted
		}
	}
	var reportDestination *execrun.Destination
	var reportSafe func() error
	var legacyReport bool
	writeReport := func(e execrun.Envelope) error {
		if *mode == "passthrough" {
			return execrun.WriteReport(*report, e)
		}
		if err := reportSafe(); err != nil {
			return err
		}
		return reportDestination.WriteReport(e)
	}
	fail := func(machine string, err error) int {
		displayErr := screenError(err)
		envelopeFilename := filename
		if !registryReady {
			envelopeFilename = ""
		}
		e := execrun.NewEnvelope("test", envelopeFilename, *target)
		e.ExitCode = 2
		e.Error = map[string]string{"code": machine, "message": displayErr.Error()}
		e.FrameErrors = runReport.FrameErrors
		e.FrameErrorsOmitted = runReport.FrameErrorsOmitted
		e.SetAppliedFaults(runReport.AppliedFaults)
		e.Summary.RequestsTotal = runReport.RequestsTotal
		if runReport.CassetteError != nil && runReport.CassetteError != err {
			message := screenError(runReport.CassetteError).Error()
			e.Diff = append(e.Diff, message)
		}
		screenEnvelope(&e, *target)
		if !registryReady && (e.Target == nil || *e.Target != "[redacted]") {
			e.Target = nil
		}
		if *report != "" && (legacyReport || reportDestination != nil) {
			if err := writeReport(e); err != nil {
				fmt.Fprintln(os.Stderr, screenError(err))
			}
		}
		if wantJSON {
			if version != 1 {
				_ = json.NewEncoder(os.Stdout).Encode(e)
			}
			cli.Error(os.Stderr, strings.ToLower(machine), displayErr, 2)
		} else {
			fmt.Fprintln(os.Stderr, displayErr)
			for _, diff := range e.Diff {
				fmt.Fprintln(os.Stderr, diff)
			}
		}
		return 2
	}
	usageErr := f.Parse(flags)
	legacyReport = *mode == "passthrough" && (usageErr == nil || !requestsMode(f, flags, "replay"))
	if usageErr != nil {
		usageErr = errors.New(testUsage)
	}
	if usageErr == nil && (filename == "" || *timeout <= 0) {
		usageErr = errors.New(testUsage)
	}
	if usageErr == nil && *mode != "passthrough" && *mode != "replay" {
		usageErr = errors.New("test mode must be passthrough or replay")
	}
	if usageErr != nil && *mode != "passthrough" {
		return fail("USAGE", usageErr)
	}
	var file *os.File
	var inputErr error
	var t tape.Tape
	var decodeErr error
	if usageErr == nil {
		file, inputErr = os.Open(filename)
		if file != nil {
			defer file.Close()
			t, decodeErr = tape.Decode(file)
			tape.ObserveConfiguredSigning(t, &registry)
			registryReady = decodeErr == nil
		}
	}
	if *report != "" && *mode != "passthrough" {
		var inputs []*execrun.Destination
		var missingInputs []string
		for _, name := range files {
			input, openErr := execrun.OpenDestination(name)
			if openErr != nil {
				if errors.Is(openErr, os.ErrNotExist) && errors.Is(inputErr, os.ErrNotExist) {
					missingInputs = append(missingInputs, name)
					continue
				}
				return fail("TAPE_IO", openErr)
			}
			defer input.Close()
			inputs = append(inputs, input)
		}
		output, openErr := execrun.OpenDestination(*report)
		if openErr != nil {
			return fail("TAPE_IO", openErr)
		}
		defer output.Close()
		var inputInfo os.FileInfo
		if file != nil {
			var err error
			inputInfo, err = file.Stat()
			if err != nil {
				return fail("TAPE_IO", err)
			}
		}
		reportSafe = func() error {
			for _, name := range missingInputs {
				input, err := execrun.OpenDestination(name)
				if errors.Is(err, os.ErrNotExist) {
					continue
				}
				if err != nil {
					return errors.New("report destination must differ from the input tape")
				}
				same, err := output.Same(input, inputInfo)
				input.Close()
				if err != nil || same {
					return errors.New("report destination must differ from the input tape")
				}
			}
			for _, input := range inputs {
				same, err := output.Same(input, inputInfo)
				if err != nil || same {
					return errors.New("report destination must differ from the input tape")
				}
			}
			return nil
		}
		if err := reportSafe(); err != nil {
			return fail("USAGE", err)
		}
		reportDestination = output
	}
	if usageErr != nil {
		return fail("USAGE", usageErr)
	}
	if inputErr != nil {
		return fail("TAPE_IO", inputErr)
	}
	_ = file.Close()
	if decodeErr != nil {
		return fail("TAPE_INVALID", decodeErr)
	}
	version = t.Version
	started := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	var results []tape.Result
	var err error
	if *mode == "replay" {
		results, runReport, err = tape.RunReplay(ctx, t, *target, *caDir, *tlsEnabled)
	} else {
		results, runReport, err = tape.RunWithTLS(ctx, t, *target, *caDir, *tlsEnabled)
	}
	if err != nil {
		var cassetteErr *proxy.CassetteError
		if errors.As(err, &cassetteErr) {
			return fail(cassetteErr.Kind, err)
		}
		return fail("INTERNAL", err)
	}
	failed := false
	for _, r := range results {
		if len(r.Failures) > 0 {
			failed = true
		}
	}
	code := 0
	if failed {
		code = 1
	}
	reportTarget := t.Target
	if *target != "" {
		reportTarget = *target
	}
	envelope := execrun.NewEnvelope("test", filename, reportTarget)
	envelope.ExitCode = code
	envelope.OK = !failed
	envelope.DurationMS = time.Since(started).Milliseconds()
	envelope.SetResults(results)
	envelope.Summary.RequestsTotal = runReport.RequestsTotal
	envelope.SetAppliedFaults(runReport.AppliedFaults)
	envelope.FrameErrors = runReport.FrameErrors
	envelope.FrameErrorsOmitted = runReport.FrameErrorsOmitted
	screenEnvelope(&envelope, reportTarget)
	if *report != "" && (*mode == "passthrough" || reportDestination != nil) {
		if e := writeReport(envelope); e != nil {
			if *mode != "passthrough" {
				reportDestination = nil
			}
			return fail("TAPE_IO", e)
		}
	}
	if *asJSON {
		var output any = results
		if t.Version >= 2 {
			output = envelope
		}
		if err := json.NewEncoder(os.Stdout).Encode(output); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
	} else {
		for _, r := range results {
			if len(r.Failures) == 0 {
				fmt.Printf("PASS %s\n", r.Name)
			} else {
				fmt.Printf("FAIL %s: %s\n", r.Name, strings.Join(r.Failures, "; "))
			}
		}
		for _, line := range missingSigningLines(envelope) {
			fmt.Println(line)
		}
	}
	if failed {
		return 1
	}
	return 0
}
func serve(args []string, isDemo bool) int {
	name := "proxy"
	if isDemo {
		name = "demo"
	}
	f := flag.NewFlagSet(name, flag.ContinueOnError)
	wantJSON := cli.JSONRequested(args)
	f.SetOutput(io.Discard)
	fail := func(machine string, err error) int {
		if wantJSON {
			cli.Error(os.Stderr, machine, err, 2)
		} else {
			fmt.Fprintln(os.Stderr, err)
		}
		return 2
	}
	listen := f.String("listen", "127.0.0.1:8080", "proxy listener")
	uiAddr := f.String("ui", "127.0.0.1:8081", "control listener")
	app := f.String("app", "127.0.0.1:3000", "demo listener")
	target := f.String("target", "", "loopback upstream")
	tapePath := f.String("tape", "", "initial tape")
	seed := f.Uint64("seed", 1, "fault seed")
	open := f.Bool("open", false, "open control UI")
	tlsEnabled := f.Bool("tls", isDemo, "enable TLS interception")
	caDir := f.String("ca-dir", "", "CA directory")
	asJSON := f.Bool("json", false, "stream JSON events")
	var upstreamAllow listFlag
	f.Var(&upstreamAllow, "upstream-allow", "allow upstream")
	var passthrough listFlag
	f.Var(&passthrough, "tls-passthrough", "tunnel matching TLS hosts without interception")
	upstreamCA := f.String("upstream-ca", "", "upstream CA")
	insecure := f.Bool("insecure-upstream", false, "skip upstream TLS verification")
	alpn := f.String("mitm-alpn", "", "MITM ALPN")
	h2tap := f.String("h2-tap", "on", "HTTP/2 tap")
	sseMax := f.Int("sse-telemetry-max", 512, "SSE telemetry limit")
	allowRemote := f.Bool("allow-remote", false, "allow remote listener")
	ingressEnv := f.String("ingress-token-env", "", "environment variable holding the fresh replay sender token")
	allowLoopbackEgress := f.Bool("allow-loopback-egress", false, "allow loopback, link-local and unspecified upstream addresses on non-loopback proxy listeners")
	if showCommandHelp(f, args, "usage: glitchdeck "+name+" [flags]") {
		return 0
	}
	if err := f.Parse(args); err != nil {
		return fail("usage", errors.New("usage: glitchdeck "+name+" [flags]"))
	}
	if f.NArg() != 0 || *sseMax < 0 || (*alpn != "" && *alpn != "h1" && *alpn != "h2") || (*h2tap != "on" && *h2tap != "off") {
		return fail("usage", errors.New("unexpected argument or invalid protocol option"))
	}
	var ingressToken *signing.IngressToken
	var ingressErr error
	f.Visit(func(arg *flag.Flag) {
		if arg.Name == "ingress-token-env" {
			ingressToken, ingressErr = signing.LoadIngressToken(*ingressEnv)
		}
	})
	if ingressErr != nil {
		return fail("usage", ingressErr)
	}
	for i, pattern := range passthrough {
		if err := proxy.ValidatePassthrough(pattern); err != nil {
			return fail("usage", fmt.Errorf("tls_passthrough[%d]: %w", i, err))
		}
	}
	cfg := fault.Config{Seed: *seed}
	var startSeq uint64
	var ignoreJSONPaths []string
	var scheduled [][]fault.Rule
	if *tapePath != "" {
		file, e := os.Open(*tapePath)
		if e != nil {
			return fail("tape_io", e)
		}
		t, e := tape.Decode(file)
		file.Close()
		if e != nil {
			return fail("tape_invalid", tape.DecoderDiagnostic(e))
		}
		cfg = fault.Config{Seed: t.Seed, Rules: t.Rules}
		startSeq = t.StartSeq
		ignoreJSONPaths = t.IgnoreJSONPaths
		scheduled = t.ScheduledRules()
		passthrough = append(passthrough, t.TLSPassthrough...)
	}
	if err := fault.CheckProxyDebug(); err != nil {
		return fail(err.Error(), err)
	}
	if len(passthrough) != 0 && !*tlsEnabled {
		fmt.Fprintln(os.Stderr, "tls-passthrough has no effect without --tls")
	}
	for _, endpoint := range []string{*listen, *uiAddr} {
		if !cli.Loopback(endpoint) {
			if *tlsEnabled && !*allowRemote {
				return fail("listen_not_loopback", errors.New("TLS listeners must be loopback unless --allow-remote is set"))
			}
			fmt.Fprintln(os.Stderr, "warning: non-loopback listener:", endpoint)
		}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var appListener net.Listener
	var err error
	if isDemo {
		host, port, e := net.SplitHostPort(*app)
		n, portErr := strconv.Atoi(port)
		if e != nil || portErr != nil || n < 0 || n > 65535 {
			return fail("usage", errors.New("invalid demo listener"))
		}
		if _, e = proxy.ParseTarget("http://" + net.JoinHostPort(host, "1")); e != nil {
			return fail("listen_not_loopback", e)
		}
		appListener, err = net.Listen("tcp", *app)
		if err != nil {
			return fail("listen_failed", err)
		}
		defer appListener.Close()
		*target = "http://" + appListener.Addr().String()
	}
	u, err := proxy.ParseExplicitTarget(*target)
	if err != nil {
		return fail("usage", err)
	}
	pl, err := net.Listen("tcp", *listen)
	if err != nil {
		return fail("listen_failed", err)
	}
	defer pl.Close()
	ul, err := net.Listen("tcp", *uiAddr)
	if err != nil {
		return fail("listen_failed", err)
	}
	defer ul.Close()
	bus := telemetry.New()
	p := proxy.New(u, cfg, bus)
	opts := proxy.Options{Demo: isDemo, UpstreamAllow: upstreamAllow, TLSPassthrough: passthrough, InsecureUpstream: *insecure, MITMALPN: *alpn, H2TapOff: *h2tap == "off", SSETelemetryMax: *sseMax, AllowLoopbackEgress: *allowLoopbackEgress, IngressToken: ingressToken}
	if *upstreamCA != "" {
		data, e := os.ReadFile(*upstreamCA)
		if e != nil {
			return fail("ca_missing", e)
		}
		pool, e := x509.SystemCertPool()
		if e != nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(data) {
			return fail("usage", errors.New("invalid upstream CA"))
		}
		opts.UpstreamCA = pool
	}
	if *tlsEnabled {
		if *caDir == "" {
			opts.CA, err = tlsmitm.Ephemeral()
		} else {
			opts.CA, err = (tlsmitm.Store{Dir: *caDir}).Load()
		}
		if err != nil {
			code := "ca_missing"
			if errors.Is(err, tlsmitm.ErrInsecurePerms) {
				code = "ca_insecure_perms"
			}
			if errors.Is(err, os.ErrNotExist) && *caDir != "" {
				err = fmt.Errorf("CA store is not initialized; run glitchdeck ca init --ca-dir %q", *caDir)
			}
			return fail(code, err)
		}
	}
	p.SetOptions(opts)
	p.SetSeq(startSeq)
	defer p.Close()
	serveProxy, err := p.PrepareServe(pl, scheduled...)
	if err != nil {
		return fail("usage", err)
	}
	demoURL := ""
	if isDemo {
		demoURL = *target
	}
	handler := ui.New(p, bus, ui.Options{Target: *target, Listen: pl.Addr().String(), UI: ul.Addr().String(), DemoURL: demoURL, IgnoreJSONPaths: ignoreJSONPaths})
	servers := []*http.Server{{Handler: handler}}
	listeners := []net.Listener{ul}
	if isDemo {
		servers = append(servers, &http.Server{Handler: demo.NewWithSigning(p.SigningSensitive), Protocols: demo.Protocols()})
		listeners = append(listeners, appListener)
	}
	errs := make(chan error, len(servers)+1)
	var events <-chan telemetry.Event
	var stopEvents func()
	if *asJSON {
		_, events, stopEvents = bus.Subscribe()
	}
	go func() { errs <- serveProxy() }()
	for i, s := range servers {
		l := listeners[i]
		go func(s *http.Server) { errs <- s.Serve(l) }(s)
	}
	var eventsDone chan struct{}
	if *asJSON {
		var fingerprint any
		var certPath any
		if opts.CA != nil {
			fingerprint = opts.CA.Fingerprint()
			if *caDir != "" {
				certPath = (tlsmitm.Store{Dir: *caDir}).CertPath()
			}
		}
		var demoValue any
		if demoURL != "" {
			demoValue = demoURL
		}
		json.NewEncoder(os.Stdout).Encode(map[string]any{"type": "ready", "proxy": "http://" + pl.Addr().String(), "ui": "http://" + ul.Addr().String(), "demo": demoValue, "tls": map[string]any{"enabled": *tlsEnabled, "ca_cert": certPath, "fingerprint": fingerprint}})
		eventsDone = make(chan struct{})
		go func() {
			defer close(eventsDone)
			writeJSONEvents(os.Stdout, bus, events, p)
		}()
	} else {
		fmt.Printf("Proxy: http://%s\nUI: http://%s\n", pl.Addr(), ul.Addr())
		if isDemo {
			fmt.Printf("Demo: %s\nOpen the UI and run a checkout.\n", demoURL)
		}
	}
	if *open {
		name, args := browserCommand(runtime.GOOS, "http://"+ul.Addr().String())
		if name == "" {
			fmt.Fprintln(os.Stderr, "warning: --open requires a loopback UI URL")
		} else {
			cmd := exec.Command(name, args...)
			if ingressToken != nil {
				cmd.Env = slices.DeleteFunc(cmd.Environ(), func(entry string) bool {
					key, _, _ := strings.Cut(entry, "=")
					return signing.IsIngressTokenEnv(*ingressEnv, key)
				})
			}
			if err := cmd.Start(); err != nil {
				fmt.Fprintln(os.Stderr, "warning: opening UI:", err)
			} else {
				go func() { _ = cmd.Wait() }()
			}
		}
	}
	code := 0
	select {
	case <-ctx.Done():
	case e := <-errs:
		if e != nil && !errors.Is(e, http.ErrServerClosed) {
			fmt.Fprintln(os.Stderr, e)
			code = 2
		}
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	for _, s := range servers {
		if s.Shutdown(shutdown) != nil {
			_ = s.Close()
		}
	}
	p.Close()
	if *asJSON {
		stopEvents()
		<-eventsDone
		json.NewEncoder(os.Stdout).Encode(map[string]any{"type": "shutdown", "exit_code": code})
	}
	return code
}

func writeJSONEvents(w io.Writer, bus *telemetry.Bus, events <-chan telemetry.Event, proxies ...*proxy.Proxy) {
	encoder := json.NewEncoder(w)
	var lastID, lastSeen uint64
	gap := func(end uint64) error {
		return encoder.Encode(map[string]any{"type": "event_gap", "first_id": lastID + 1, "last_id": end})
	}
	for event := range events {
		lastSeen = event.ID
		var registry *signing.Sensitive
		if len(proxies) != 0 {
			registry = proxies[0].SigningSensitive()
		}
		_, revision := registry.State()
		event = bus.Filter(event)
		write := func() error {
			if event.ID > lastID+1 {
				if err := gap(event.ID - 1); err != nil {
					return err
				}
			}
			lastID = event.ID
			return encoder.Encode(map[string]any{"type": "event", "event": event})
		}
		if registry == nil {
			_ = write()
			continue
		}
		_, err := proxies[0].WithSigningRegistry(registry, func() error {
			_, err := registry.WithRevision(revision, func() error {
				if output, ok := w.(*os.File); ok && output.SetWriteDeadline(time.Now().Add(5*time.Second)) == nil {
					defer output.SetWriteDeadline(time.Time{})
				}
				return write()
			})
			return err
		})
		if err != nil {
			return
		}
	}
	if lastSeen > lastID {
		_ = gap(lastSeen)
	}
}

func browserCommand(goos, rawURL string) (string, []string) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "http" || u.User != nil || !cli.Loopback(net.JoinHostPort(u.Hostname(), u.Port())) {
		return "", nil
	}
	switch goos {
	case "darwin":
		return "open", []string{rawURL}
	case "windows":
		return "rundll32", []string{"url.dll,FileProtocolHandler", rawURL}
	default:
		return "xdg-open", []string{rawURL}
	}
}
