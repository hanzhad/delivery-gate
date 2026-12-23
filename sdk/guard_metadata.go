package sdk

import "strings"

// TrustSuggestion describes an owner-approved list-append trust option for a guard prompt.
type TrustSuggestion struct {
	ConfigKey    string `json:"config_key"`
	Op           string `json:"op"`
	Value        string `json:"value"`
	DisplayLabel string `json:"display_label"`
}

// GuardMetadata defines the optional Seam 2 metadata envelope carried in GuardResult.Metadata.
type GuardMetadata struct {
	RuleID             string           `json:"rule_id,omitempty"`
	ThreatIDs          []string         `json:"threat_ids,omitempty"`
	Echelon            string           `json:"echelon,omitempty"`
	AllowOverride      *bool            `json:"allow_override,omitempty"`
	AllowTrustPersist  *bool            `json:"allow_trust_persist,omitempty"`
	SupportsQuarantine bool             `json:"supports_quarantine,omitempty"`
	QuarantineTarget   string           `json:"quarantine_target,omitempty"`
	TrustSuggestion    *TrustSuggestion `json:"trust_suggestion,omitempty"`
	RemediationHint    string           `json:"remediation_hint,omitempty"`
}

func isNonPersistableRuleID(ruleID string) bool {
	u := strings.ToUpper(strings.TrimSpace(ruleID))
	return strings.HasPrefix(u, "MAL-") || strings.Contains(u, "TAMPER_DETECTED")
}

// ToMap converts GuardMetadata to a GuardResult.Metadata map and enforces non-persistable rule invariants.
func (m GuardMetadata) ToMap() map[string]any {
	out := map[string]any{}
	if m.RuleID != "" {
		out["rule_id"] = m.RuleID
	}
	if len(m.ThreatIDs) > 0 {
		out["threat_ids"] = append([]string(nil), m.ThreatIDs...)
	}
	switch strings.ToLower(strings.TrimSpace(m.Echelon)) {
	case "e1", "e2", "e3":
		out["echelon"] = strings.ToLower(strings.TrimSpace(m.Echelon))
	}
	if m.AllowOverride != nil {
		out["allow_override"] = *m.AllowOverride
	}
	if isNonPersistableRuleID(m.RuleID) {
		out["allow_trust_persist"] = false
	} else if m.AllowTrustPersist != nil {
		out["allow_trust_persist"] = *m.AllowTrustPersist
	}
	if m.SupportsQuarantine {
		out["supports_quarantine"] = true
	}
	if m.QuarantineTarget != "" {
		out["quarantine_target"] = m.QuarantineTarget
	}
	if m.TrustSuggestion != nil && strings.TrimSpace(m.TrustSuggestion.Op) == "append" {
		out["trust_suggestion"] = map[string]any{
			"config_key":    m.TrustSuggestion.ConfigKey,
			"op":            "append",
			"value":         m.TrustSuggestion.Value,
			"display_label": m.TrustSuggestion.DisplayLabel,
		}
	}
	if m.RemediationHint != "" {
		out["remediation_hint"] = m.RemediationHint
	}
	return out
}
