package execrun

import (
	"github.com/hardw00t/glitchdeck/internal/proxy"
	"github.com/hardw00t/glitchdeck/internal/signing"
)

func (e *Envelope) SetAppliedFaults(faults []proxy.AppliedFault) {
	for _, fault := range faults {
		id := fault.RuleID
		if signing.MatchesCredential(id) {
			id = "[redacted]"
		}
		entry := map[string]any{"rule_id": id, "type": fault.Type, "count": fault.Count}
		if fault.Replays != nil {
			entry["replays"] = fault.Replays
			for name, count := range fault.Replays.MissingSigningEnv {
				if e.SigningSecretMissing == nil {
					e.SigningSecretMissing = make(map[string]uint64)
				}
				e.SigningSecretMissing[name] += count
			}
		}
		if fault.Type == "dup-webhook" && fault.SkipReasons["replay_capacity_exceeded"] != 0 {
			entry["skip_reasons"] = map[string]uint64{"replay_capacity_exceeded": fault.SkipReasons["replay_capacity_exceeded"]}
		}
		e.FaultsTriggered = append(e.FaultsTriggered, entry)
		e.Summary.FaultsTriggered += fault.Count
	}
}
