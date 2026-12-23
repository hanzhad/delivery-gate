package runtime

import (
	"slices"
	"strings"

	"github.com/hanzhad/delivery-gate/internal/core"
)

// TrustSuggestion describes an owner-approved list-append trust option for a guard prompt.
type TrustSuggestion struct {
	ConfigKey    string `json:"config_key"`
	Op           string `json:"op"`
	Value        string `json:"value"`
	DisplayLabel string `json:"display_label"`
}

// GuardMetadata holds normalized Seam 2 attribution and UX metadata from a guard app response.
type GuardMetadata struct {
	RuleID             string           `json:"rule_id,omitempty"`
	ThreatIDs          []string         `json:"threat_ids,omitempty"`
	Echelon            string           `json:"echelon,omitempty"`
	AllowOverride      bool             `json:"allow_override"`
	AllowTrustPersist  bool             `json:"allow_trust_persist"`
	SupportsQuarantine bool             `json:"supports_quarantine,omitempty"`
	QuarantineTarget   string           `json:"quarantine_target,omitempty"`
	TrustSuggestion    *TrustSuggestion `json:"trust_suggestion,omitempty"`
	RemediationHint    string           `json:"remediation_hint,omitempty"`
}

// ExtractGuardMetadata parses Seam 2 metadata from a raw guard response envelope and enforces defaults and invariants.
func ExtractGuardMetadata(raw map[string]any, action core.GuardAction) GuardMetadata {
	out := GuardMetadata{
		AllowOverride: action == core.GuardActionAsk,
	}
	src := raw
	if meta, ok := raw["metadata"].(map[string]any); ok && meta != nil {
		src = meta
	}
	if src == nil {
		return out
	}
	out.RuleID = strings.TrimSpace(strVal(src["rule_id"]))
	out.ThreatIDs = asStrSliceRT(src["threat_ids"])
	switch strings.ToLower(strings.TrimSpace(strVal(src["echelon"]))) {
	case "e1", "e2", "e3":
		out.Echelon = strings.ToLower(strings.TrimSpace(strVal(src["echelon"])))
	}
	if v, ok := src["allow_override"].(bool); ok {
		out.AllowOverride = v
	}
	if v, ok := src["allow_trust_persist"].(bool); ok {
		out.AllowTrustPersist = v
	}
	upperRule := strings.ToUpper(out.RuleID)
	if strings.HasPrefix(upperRule, "MAL-") || strings.Contains(upperRule, "TAMPER_DETECTED") {
		out.AllowTrustPersist = false
	}
	if v, ok := src["supports_quarantine"].(bool); ok {
		out.SupportsQuarantine = v
	}
	out.QuarantineTarget = strings.TrimSpace(strVal(src["quarantine_target"]))
	out.RemediationHint = strings.TrimSpace(strVal(src["remediation_hint"]))
	if ts, ok := src["trust_suggestion"].(map[string]any); ok {
		if strings.TrimSpace(strVal(ts["op"])) == "append" {
			out.TrustSuggestion = &TrustSuggestion{
				ConfigKey:    strings.TrimSpace(strVal(ts["config_key"])),
				Op:           "append",
				Value:        strings.TrimSpace(strVal(ts["value"])),
				DisplayLabel: strings.TrimSpace(strVal(ts["display_label"])),
			}
		}
	}
	return out
}

func mergeProtectedEnvVars(extra []string) []string {
	out := []string{"DELIVERY_GATE_HOME", "PR_GATE_STATE_DIR"}
	for _, ev := range extra {
		if t := strings.TrimSpace(ev); t != "" && !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return out
}
