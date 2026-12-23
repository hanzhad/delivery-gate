package sdk

import (
	"slices"
	"testing"
)

func TestGuardMetadataToMap(t *testing.T) {
	allowTrue := true
	meta := GuardMetadata{
		RuleID:             "RULE-101",
		ThreatIDs:          []string{"TH-301", "TH-302"},
		Echelon:            "e1",
		AllowOverride:      &allowTrue,
		AllowTrustPersist:  &allowTrue,
		SupportsQuarantine: true,
		QuarantineTarget:   "/tmp/q",
		TrustSuggestion: &TrustSuggestion{
			ConfigKey:    "allowlisted_packages",
			Op:           "append",
			Value:        "pkg:foo",
			DisplayLabel: "Trust foo",
		},
		RemediationHint: "Inspect before running.",
	}
	m := meta.ToMap()
	if m["rule_id"] != "RULE-101" {
		t.Fatalf("rule_id = %v, want RULE-101", m["rule_id"])
	}
	if ids, ok := m["threat_ids"].([]string); !ok || !slices.Equal(ids, []string{"TH-301", "TH-302"}) {
		t.Fatalf("threat_ids = %#v, want [TH-301 TH-302]", m["threat_ids"])
	}
	if m["echelon"] != "e1" {
		t.Fatalf("echelon = %v, want e1", m["echelon"])
	}
	if m["allow_override"] != true {
		t.Fatalf("allow_override = %v, want true", m["allow_override"])
	}
	if m["allow_trust_persist"] != true {
		t.Fatalf("allow_trust_persist = %v, want true", m["allow_trust_persist"])
	}
	if m["supports_quarantine"] != true || m["quarantine_target"] != "/tmp/q" {
		t.Fatalf("quarantine fields = (%v, %v), want (true, /tmp/q)", m["supports_quarantine"], m["quarantine_target"])
	}
	if m["remediation_hint"] != "Inspect before running." {
		t.Fatalf("remediation_hint = %v, want Inspect before running.", m["remediation_hint"])
	}
	ts, ok := m["trust_suggestion"].(map[string]any)
	if !ok || ts["config_key"] != "allowlisted_packages" || ts["op"] != "append" || ts["value"] != "pkg:foo" || ts["display_label"] != "Trust foo" {
		t.Fatalf("trust_suggestion = %#v, want complete append suggestion", m["trust_suggestion"])
	}

	for _, ruleID := range []string{"MAL-001", "mal-xyz", "TAMPER_DETECTED"} {
		t.Run("no_trust_persist_"+ruleID, func(t *testing.T) {
			bad := GuardMetadata{
				RuleID:            ruleID,
				AllowTrustPersist: &allowTrue,
			}
			got := bad.ToMap()
			if got["allow_trust_persist"] != false {
				t.Fatalf("rule_id %s: allow_trust_persist = %v, want false", ruleID, got["allow_trust_persist"])
			}
		})
	}
}