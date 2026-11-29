package execrun

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/tape"
	"github.com/hardw00t/glitchdeck/internal/telemetry"
)

type assertionLimits struct {
	remaining int
	omitted   int
	dial      func(context.Context, string, string) (net.Conn, error)
}

func (l *assertionLimits) trim(r tape.Result) tape.Result {
	for _, failure := range r.Failures {
		l.remaining -= len(failure)
		if l.remaining < 0 {
			l.omitted++
			r.Failures = []string{"assertion diagnostics omitted"}
			break
		}
	}
	return r
}

func assertions(ctx context.Context, t tape.Tape, proxyURL, directURL, password string, events []telemetry.Event, limits *assertionLimits, registry func() *signing.Sensitive, roots ...*x509.CertPool) []tape.Result {
	if len(t.Assertions) == 0 {
		return nil
	}
	private := limits != nil
	signingEnabled := t.HasSigning()
	redact := private || signingEnabled
	out := make([]tape.Result, 0, len(t.Assertions))
	add := func(r tape.Result) {
		if private {
			r = limits.trim(r)
		}
		out = append(out, r)
	}
	client := http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if signingEnabled || private || len(roots) > 0 && roots[0] != nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		if signingEnabled {
			transport.DisableKeepAlives = true
		}
		if private {
			transport.Proxy = nil
		}
		if len(roots) > 0 && roots[0] != nil {
			transport.TLSClientConfig = &tls.Config{RootCAs: roots[0], MinVersion: tls.VersionTLS12}
		}
		client.Transport = transport
		defer transport.CloseIdleConnections()
	}
	directClient := client
	if private && limits.dial != nil {
		transport := client.Transport.(*http.Transport).Clone()
		transport.DialContext = limits.dial
		directClient.Transport = transport
		defer transport.CloseIdleConnections()
	}
	for _, a := range t.Assertions {
		if private && ctx.Err() != nil {
			break
		}
		if a.HTTPGet == "" {
			add(observedAssertion(a, t, events))
			continue
		}
		r := tape.Result{Name: a.Name, Failures: []string{}}
		base := proxyURL
		if a.Direct {
			base = directURL
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+a.HTTPGet, nil)
		if err != nil {
			r.Failures = append(r.Failures, "invalid assertion request URL")
			add(r)
			continue
		}
		if password != "" && !a.Direct {
			req.Header.Set("Proxy-Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte("glitchdeck:"+password)))
		}
		start := time.Now()
		requestClient := &client
		if a.Direct {
			requestClient = &directClient
		}
		resp, err := requestClient.Do(req)
		if err != nil {
			message := "assertion request failed"
			if !redact {
				if authority := publicTargetAuthority(req.URL, true); authority != "" {
					message += ": " + authority
				}
			}
			r.Failures = append(r.Failures, message)
			add(r)
			continue
		}
		bodyLimit := int64(4 << 20)
		if private && len(a.JSONEq) > 0 {
			bodyLimit++
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, bodyLimit))
		resp.Body.Close()
		var sensitive *signing.Sensitive
		if registry != nil {
			sensitive = registry()
		}
		if a.Direct && sensitive != nil {
			sensitive.ObserveHeader(resp.Header)
			if err == nil {
				sensitive.ObserveHeader(resp.Trailer)
			}
		}
		if err != nil {
			if redact {
				r.Failures = append(r.Failures, "could not read assertion response")
			} else {
				r.Failures = append(r.Failures, err.Error())
			}
		}
		if a.ExpectStatus != 0 && resp.StatusCode != a.ExpectStatus {
			r.Failures = append(r.Failures, fmt.Sprintf("status: expected %d, got %d", a.ExpectStatus, resp.StatusCode))
		}
		if a.MaxLatencyMS > 0 && time.Since(start) > time.Duration(a.MaxLatencyMS)*time.Millisecond {
			r.Failures = append(r.Failures, "latency exceeded")
		}
		if len(a.JSONEq) > 0 {
			if private && len(body) > 4<<20 {
				r.Failures = append(r.Failures, "assertion response too large")
			} else if redact {
				r.Failures = append(r.Failures, tape.CheckAssertionJSONRedacted(body, a.JSONEq, sensitive)...)
			} else {
				r.Failures = append(r.Failures, tape.CheckAssertionJSON(body, a.JSONEq, nil, sensitive)...)
			}
		}
		add(r)
	}
	return out
}
