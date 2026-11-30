package proxy

import "github.com/hardw00t/glitchdeck/internal/telemetry"

// PublishFaultState publishes a screened state that remains screenable at delivery.
func (p *Proxy) PublishFaultState(bus *telemetry.Bus, state map[string]any) {
	bus.PublishWithMetadata("fault_state", p.PublicFaultState(state), previewMetadataFaultState)
}
