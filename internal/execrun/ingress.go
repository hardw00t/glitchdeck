package execrun

import (
	"net"
	"os"
	"slices"
	"strings"

	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/signing"
	"github.com/hardw00t/glitchdeck/internal/tape"
)

func (o Options) prepareProxy(p *proxy.Proxy, listener net.Listener, opts proxy.Options, t tape.Tape) (func() error, error) {
	if o.IngressTokenEnv != nil {
		token, err := signing.LoadIngressToken(*o.IngressTokenEnv)
		if err != nil {
			return nil, err
		}
		opts.IngressToken = token
	}
	p.SetOptions(opts)
	return p.PrepareServe(listener, t.ScheduledRules()...)
}

func (o Options) childEnvironment(env []string, replay bool) []string {
	if !replay && o.IngressTokenEnv == nil {
		return env
	}
	return slices.DeleteFunc(env, func(entry string) bool {
		name, _, _ := strings.Cut(entry, "=")
		if o.IngressTokenEnv != nil && signing.IsIngressTokenEnv(*o.IngressTokenEnv, name) {
			return true
		}
		const prefix = "GLITCHDECK_"
		return replay && len(name) >= len(prefix) && strings.EqualFold(name[:len(prefix)], prefix)
	})
}

func (o Options) inheritedBypass(name string) string {
	if o.IngressTokenEnv != nil && signing.IsIngressTokenEnv(*o.IngressTokenEnv, name) {
		return ""
	}
	return os.Getenv(name)
}
