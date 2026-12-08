package proxy

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"

	"github.com/hardw00t/glitchdeck/internal/fault"
	"github.com/hardw00t/glitchdeck/internal/signing"
)

const ingressHeader = "X-Glitchdeck-Ingress-Token"

type ingressAdmissionKey struct{}

func loopbackIngress(addr net.Addr) bool {
	tcp, ok := addr.(*net.TCPAddr)
	if !ok || tcp == nil {
		return false
	}
	ip, ok := netip.AddrFromSlice(tcp.IP)
	return ok && ip.Unmap().IsLoopback()
}

func bindAddress(addr net.Addr) string {
	if addr != nil {
		return addr.String()
	}
	return ""
}

func (o Options) checkReplayConfig(loopback bool, rules []fault.Rule, scheduled [][]fault.Rule) error {
	if err := o.checkReplayPolicy(loopback, rules); err != nil {
		return err
	}
	for _, rules := range scheduled {
		if err := o.checkReplayPolicy(loopback, rules); err != nil {
			return err
		}
	}
	return nil
}

func (o Options) checkReplayPolicy(loopback bool, rules []fault.Rule) error {
	for _, rule := range rules {
		if rule.Fault.Type != "dup-webhook" || !freshReplay(rule.Fault.Params) {
			continue
		}
		if o.InsecureUpstream && o.CassetteUpstream == nil {
			return errors.New("fresh replay signing requires upstream TLS verification")
		}
		if o.IngressToken == nil {
			if !loopback {
				return errors.New("fresh replay signing on a shared listener requires --ingress-token-env")
			}
			continue
		}
		config, err := signing.Parse(rule.Fault.Params["signing"], "fault.params.signing")
		if err == nil && o.IngressToken.Matches(os.Getenv(config.SecretEnv)) {
			return errors.New("ingress token must differ from the outbound signing secret")
		}
	}
	return nil
}

func (p *Proxy) consumeIngress(h http.Header) bool {
	var value string
	var count int
	for name, values := range h {
		if strings.EqualFold(name, ingressHeader) {
			delete(h, name)
			count += len(values)
			if len(values) == 1 {
				value = values[0]
			}
		}
	}
	return count == 1 && !strings.Contains(value, ",") && p.options.IngressToken.Matches(value)
}

func (p *Proxy) ingressRequired() bool {
	return p.options.IngressToken != nil || !p.ingressLoopback.Load()
}

func (p *Proxy) replayIngressAllowed(r *http.Request) bool {
	if admitted, ok := r.Context().Value(ingressAdmissionKey{}).(bool); ok {
		return admitted
	}
	return !p.ingressRequired()
}

func stripRequestTrailers(h http.Header, reverse bool) {
	for name := range h {
		if strings.EqualFold(name, ingressHeader) || reverse && reverseForwardingHeader(name) {
			delete(h, name)
		}
	}
}

func reverseForwardingHeader(name string) bool {
	return strings.EqualFold(name, "Forwarded") || strings.EqualFold(name, "X-Forwarded-For")
}

func (p *Proxy) reverseRequest(r *http.Request) bool {
	return !r.URL.IsAbs() && !MetaFrom(r.Context()).MITM && p.target != nil
}
