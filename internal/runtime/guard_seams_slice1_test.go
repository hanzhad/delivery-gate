package runtime

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/hanzhad/delivery-gate/internal/core"
)

func TestValidateAppManifestProtectedEnvVars(t *testing.T) {
	mf := map[string]any{
		"guard": map[string]any{
			"protected_env_vars": []any{"DELIVERY_GATE_GUARDED", "DELIVERY_GATE_BYPASS"},
		},
	}
	if _, err := ValidateAppManifest(mf, "ok-env-guard"); err != nil {
		t.Fatalf("ValidateAppManifest rejected valid protected_env_vars: %v", err)
	}

	for _, bad := range []any{"DELIVERY_GATE_GUARDED", []any{123}, true} {
		badMF := map[string]any{
			"guard": map[string]any{
				"protected_env_vars": bad,
			},
		}
		_, err := ValidateAppManifest(badMF, "bad-env-guard")
		var te *TrustError
		if err == nil || !errors.As(err, &te) || te.Code != "TRUST_ERROR" {
			t.Fatalf("ValidateAppManifest(%#v) err = %v, want TRUST_ERROR", bad, err)
		}
	}
}

func TestLoadGlobalGuardMetaProtectedEnvVars(t *testing.T) {
	homeDir := t.TempDir()
	appDir := filepath.Join(homeDir, "apps", "env-guard")
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatalf("mkdir appDir: %v", err)
	}
	manifest := map[string]any{
		"api_version": 1,
		"name":        "env-guard",
		"version":     "1.0.0",
		"provides":    []any{"guard"},
		"guard": map[string]any{
			"protected_env_vars": []any{"DELIVERY_GATE_GUARDED", "CUSTOM_MARKER"},
		},
	}
	mb, err := json.Marshal(manifest)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	mfPath := filepath.Join(appDir, "app.json")
	if err := os.WriteFile(mfPath, mb, 0o600); err != nil {
		t.Fatalf("write app.json: %v", err)
	}
	sum := sha256.Sum256(mb)
	if _, err := UpdateAppsLock(homeDir, func(lk map[string]any) error {
		apps, _ := lk["apps"].(map[string]any)
		if apps == nil {
			apps = map[string]any{}
			lk["apps"] = apps
		}
		apps["env-guard"] = map[string]any{
			"version":      "1.0.0",
			"source":       "official",
			"source_url":   "",
			"platform":     "any",
			"installed_at": "2026-12-22T00:00:00Z",
			"api_version":  1,
			"kind":         "script",
			"entrypoint":   "",
			"files":        map[string]any{"app.json": hex.EncodeToString(sum[:])},
		}
		return nil
	}); err != nil {
		t.Fatalf("UpdateAppsLock: %v", err)
	}

	gm, err := loadGlobalGuardMeta(homeDir, false)
	if err != nil {
		t.Fatalf("loadGlobalGuardMeta error: %v", err)
	}
	if !slices.Contains(gm.protectedEnvVars, "DELIVERY_GATE_GUARDED") || !slices.Contains(gm.protectedEnvVars, "CUSTOM_MARKER") {
		t.Fatalf("protectedEnvVars = %v, want DELIVERY_GATE_GUARDED and CUSTOM_MARKER", gm.protectedEnvVars)
	}
}

func TestExtractGuardMetadata(t *testing.T) {
	t.Run("defaults_on_deny_and_ask", func(t *testing.T) {
		denyMeta := ExtractGuardMetadata(map[string]any{}, core.GuardActionDeny)
		if denyMeta.AllowOverride {
			t.Fatalf("deny AllowOverride = true, want false")
		}
		askMeta := ExtractGuardMetadata(map[string]any{}, core.GuardActionAsk)
		if !askMeta.AllowOverride {
			t.Fatalf("ask AllowOverride = false, want true")
		}
	})

	t.Run("nested_metadata_and_append_suggestion", func(t *testing.T) {
		raw := map[string]any{
			"metadata": map[string]any{
				"rule_id":             "RULE-42",
				"threat_ids":          []any{"TH-301"},
				"echelon":             "e2",
				"allow_override":      true,
				"allow_trust_persist": true,
				"supports_quarantine": true,
				"quarantine_target":   "/tmp/quarantine",
				"remediation_hint":    "Review script first.",
				"trust_suggestion": map[string]any{
					"config_key":    "allowlisted_packages",
					"op":            "append",
					"value":         "pkg:demo",
					"display_label": "Trust demo",
				},
			},
		}
		got := ExtractGuardMetadata(raw, core.GuardActionAsk)
		if got.RuleID != "RULE-42" || !slices.Equal(got.ThreatIDs, []string{"TH-301"}) || got.Echelon != "e2" {
			t.Fatalf("unexpected identity fields: %+v", got)
		}
		if !got.AllowOverride || !got.AllowTrustPersist || !got.SupportsQuarantine || got.QuarantineTarget != "/tmp/quarantine" {
			t.Fatalf("unexpected policy fields: %+v", got)
		}
		if got.TrustSuggestion == nil || got.TrustSuggestion.Op != "append" || got.TrustSuggestion.Value != "pkg:demo" {
			t.Fatalf("unexpected trust_suggestion: %+v", got.TrustSuggestion)
		}
	})

	t.Run("forces_no_trust_persist_and_rejects_bad_echelon_or_op", func(t *testing.T) {
		for _, ruleID := range []string{"MAL-77", "TAMPER_DETECTED"} {
			raw := map[string]any{
				"metadata": map[string]any{
					"rule_id":             ruleID,
					"echelon":             "e9",
					"allow_trust_persist": true,
					"trust_suggestion": map[string]any{
						"config_key": "k",
						"op":         "replace",
						"value":      "v",
					},
				},
			}
			got := ExtractGuardMetadata(raw, core.GuardActionDeny)
			if got.AllowTrustPersist {
				t.Fatalf("%s: AllowTrustPersist = true, want false", ruleID)
			}
			if got.Echelon != "" {
				t.Fatalf("%s: Echelon = %q, want empty", ruleID, got.Echelon)
			}
			if got.TrustSuggestion != nil {
				t.Fatalf("%s: TrustSuggestion = %+v, want nil", ruleID, got.TrustSuggestion)
			}
		}
	})
}