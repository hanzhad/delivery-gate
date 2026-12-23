package core

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type stubLeaseWorkspace struct {
	WorkspacePort
	allowLease bool
	leaseErr   error
}

func (s stubLeaseWorkspace) VerifySessionLease(_ context.Context, _, _, _ string) (bool, error) {
	return s.allowLease, s.leaseErr
}

func TestResolveEffectiveConfigPathRulesOverridesAndSessionLease(t *testing.T) {
	root := t.TempDir()
	now := testOverrideNow
	opts := ParseOptions{Now: &now, RequireUnexpired: false, AppManifestLoader: weakeningManifestLoader}
	raw := baseRepoRaw()
	raw["path_rules"] = []any{
		map[string]any{
			"name":                 "docs",
			"when_all_files_match": []any{"docs/**", "*.md"},
			"apps":                 map[string]any{"ci": map[string]any{"enabled": false}},
		},
	}
	raw["overrides"] = []any{
		map[string]any{
			"id":         "ovr-expired",
			"scope":      map[string]any{"pr": 42},
			"apps":       map[string]any{"ci": map[string]any{"max_lines": 800}},
			"reason":     "old",
			"expires_at": now.Add(-time.Minute).Format(time.RFC3339),
		},
		map[string]any{
			"id":         "ovr-wrong-pr",
			"scope":      map[string]any{"pr": 99},
			"apps":       map[string]any{"ci": map[string]any{"max_lines": 800}},
			"reason":     "other pr",
			"expires_at": now.Add(time.Hour).Format(time.RFC3339),
		},
		map[string]any{
			"id":         "ovr-session",
			"scope":      map[string]any{"pr": 42, "session": "sess-1"},
			"apps":       map[string]any{"ci": map[string]any{"max_lines": 900}},
			"reason":     "scoped waiver",
			"expires_at": now.Add(time.Hour).Format(time.RFC3339),
		},
	}
	cfg, err := ParseConfig(raw, root, opts)
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}

	// Docs-only files trigger path_rule; lease mismatch skips weakening session override.
	prNum := 42
	sessID := "sess-1"
	headRef := "feat/test"
	eff1, meta1, err := ResolveEffectiveConfig(context.Background(), cfg, ResolveOptions{
		ChangedFiles: []string{"docs/guide.md", "README.md"},
		PRNumber:     &prNum,
		SessionID:    &sessID,
		HeadRef:      &headRef,
		Workspace:    stubLeaseWorkspace{allowLease: false},
		Now:          &now,
	})
	if err != nil {
		t.Fatalf("ResolveEffectiveConfig failed: %v", err)
	}
	matched := meta1["matched_path_rules"].([]string)
	if len(matched) != 1 || matched[0] != "docs" {
		t.Errorf("matched_path_rules = %v, want [docs]", matched)
	}
	skipped := meta1["skipped_overrides"].([]map[string]any)
	if len(skipped) != 3 {
		t.Fatalf("expected 3 skipped overrides, got %v", skipped)
	}
	if skipped[0]["reason"] != "expired" || skipped[1]["reason"] != "scope_mismatch" || skipped[2]["reason"] != "session_lease_mismatch" {
		t.Errorf("unexpected skipped reasons: %v", skipped)
	}
	for _, b := range eff1.Apps {
		if b.ID == "ci" && b.Enabled {
			t.Errorf("ci should be disabled by docs path_rule")
		}
	}

	// Valid lease applies weakening override; prod files do not trigger docs path_rule.
	eff2, meta2, err := ResolveEffectiveConfig(context.Background(), cfg, ResolveOptions{
		ChangedFiles: []string{"internal/core/app.go"},
		PRNumber:     &prNum,
		SessionID:    &sessID,
		HeadRef:      &headRef,
		Workspace:    stubLeaseWorkspace{allowLease: true},
		Now:          &now,
	})
	if err != nil {
		t.Fatalf("ResolveEffectiveConfig with valid lease failed: %v", err)
	}
	applied := meta2["applied_overrides"].([]map[string]any)
	if len(applied) != 1 || applied[0]["id"] != "ovr-session" {
		t.Fatalf("applied_overrides = %v, want [ovr-session]", applied)
	}
	for _, b := range eff2.Apps {
		if b.ID == "ci" && b.Options["max_lines"] != 900 {
			t.Errorf("ci max_lines = %v, want 900", b.Options["max_lines"])
		}
	}

}

func TestWriteConfigAddOverrideAutoPruneAndClearOverride(t *testing.T) {
	root := t.TempDir()
	now := testOverrideNow
	opts := ParseOptions{Now: &now, AppManifestLoader: weakeningManifestLoader}

	// WriteConfig auto-prunes expired overrides before writing.
	raw := baseRepoRaw()
	raw["overrides"] = []any{
		map[string]any{
			"id":         "stale-ovr",
			"scope":      map[string]any{"pr": 1},
			"apps":       map[string]any{"ci": map[string]any{"enabled": false}},
			"reason":     "old",
			"expires_at": now.Add(-2 * time.Hour).Format(time.RFC3339),
		},
	}
	cfg, err := WriteConfig(root, raw, opts)
	if err != nil {
		t.Fatalf("WriteConfig failed: %v", err)
	}
	if len(cfg.Overrides) != 0 {
		t.Errorf("WriteConfig should prune expired override, got %+v", cfg.Overrides)
	}

	cfgPath := filepath.Join(root, ".delivery-gate", "config.json")
	ovrPath := filepath.Join(root, ".delivery-gate", "overrides.json")

	// WriteConfig omits "overrides" key from config.json when empty after pruning.
	afterWrite, err := ReadConfigJSON(cfgPath, "CONFIG_ERROR")
	if err != nil {
		t.Fatalf("ReadConfigJSON after WriteConfig: %v", err)
	}
	if _, hasOverrides := afterWrite["overrides"]; hasOverrides {
		t.Errorf("config.json should omit \"overrides\" when empty after pruning, got %v", afterWrite["overrides"])
	}

	cfgBeforeAdd, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("ReadFile config.json before AddOverride: %v", err)
	}

	// AddOverride auto-scopes to sessionID when no narrow scope is given.
	sessID := "session-xyz"
	added, err := AddOverride(root, map[string]any{
		"id":         "active-ovr",
		"scope":      map[string]any{"repo": "acme/example"},
		"apps":       map[string]any{"ci": map[string]any{"max_lines": 700}},
		"reason":     "temporary budget",
		"expires_at": now.Add(time.Hour).Format(time.RFC3339),
	}, &sessID, opts)
	if err != nil {
		t.Fatalf("AddOverride failed: %v", err)
	}
	if added.SessionSHA256 == nil || *added.SessionSHA256 != HashSessionID(sessID) {
		t.Errorf("AddOverride session_sha256 mismatch: %+v", added)
	}

	// AddOverride writes to overrides.json and leaves config.json unchanged.
	ovrBytes, err := os.ReadFile(ovrPath)
	if err != nil {
		t.Errorf("expected overrides.json after AddOverride: %v", err)
	} else if !strings.Contains(string(ovrBytes), "active-ovr") {
		t.Errorf("overrides.json = %q, want entry containing %q", string(ovrBytes), "active-ovr")
	}
	cfgAfterAdd, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("ReadFile config.json after AddOverride: %v", err)
	}
	if !bytes.Equal(cfgAfterAdd, cfgBeforeAdd) {
		t.Errorf("AddOverride mutated config.json:\nbefore: %s\nafter:  %s", cfgBeforeAdd, cfgAfterAdd)
	}

	// LoadConfig loads the active override from overrides.json.
	loaded, err := LoadConfig(root, opts)
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}
	if len(loaded.Overrides) != 1 || loaded.Overrides[0].ID != "active-ovr" {
		t.Errorf("LoadConfig.Overrides = %+v, want single override active-ovr", loaded.Overrides)
	}

	// Duplicate active ID rejected.
	_, err = AddOverride(root, map[string]any{
		"id":         "active-ovr",
		"scope":      map[string]any{"pr": 5},
		"apps":       map[string]any{"ci": map[string]any{"max_lines": 700}},
		"reason":     "dup",
		"expires_at": now.Add(time.Hour).Format(time.RFC3339),
	}, nil, opts)
	assertConfigErr(t, err, "CONFIG_ERROR")

	// A-09: Once active-ovr expires, AddOverride auto-prunes it and allows reusing its ID.
	later := now.Add(2 * time.Hour)
	laterOpts := ParseOptions{Now: &later, AppManifestLoader: weakeningManifestLoader}
	reused, err := AddOverride(root, map[string]any{
		"id":         "active-ovr",
		"scope":      map[string]any{"pr": 7},
		"apps":       map[string]any{"ci": map[string]any{"max_lines": 650}},
		"reason":     "fresh waiver after expiry",
		"expires_at": later.Add(time.Hour).Format(time.RFC3339),
	}, nil, laterOpts)
	if err != nil {
		t.Fatalf("AddOverride after expiry failed: %v", err)
	}
	if reused.ID != "active-ovr" {
		t.Errorf("reused.ID = %q, want active-ovr", reused.ID)
	}

	// ClearOverride removes existing override and returns NOT_FOUND on missing ID.
	cleared, err := ClearOverride(root, "active-ovr")
	if err != nil || cleared != "active-ovr" {
		t.Fatalf("ClearOverride failed: (%q, %v)", cleared, err)
	}
	_, err = ClearOverride(root, "active-ovr")
	assertConfigErr(t, err, "NOT_FOUND")

	// ClearOverride deletes overrides.json when empty and leaves config.json unchanged.
	if _, err := os.Stat(ovrPath); !os.IsNotExist(err) {
		t.Errorf("expected overrides.json to be deleted after clearing last override, stat err = %v", err)
	}
	cfgAfterClear, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("ReadFile config.json after ClearOverride: %v", err)
	}
	if !bytes.Equal(cfgAfterClear, cfgBeforeAdd) {
		t.Errorf("ClearOverride mutated config.json:\nbefore: %s\nafter:  %s", cfgBeforeAdd, cfgAfterClear)
	}
	if _, err := os.Stat(filepath.Join(root, ".delivery-gate", ".gitignore")); err != nil {
		t.Errorf("expected .gitignore on disk: %v", err)
	}

	// Symlinked overrides.json is rejected with CONFIG_ERROR.
	symRoot := t.TempDir()
	symDG := filepath.Join(symRoot, ".delivery-gate")
	if err := os.MkdirAll(symDG, 0o755); err != nil {
		t.Fatalf("MkdirAll symDG: %v", err)
	}
	targetFile := filepath.Join(t.TempDir(), "target-overrides.json")
	if err := os.WriteFile(targetFile, []byte("[]"), 0o600); err != nil {
		t.Fatalf("write target overrides: %v", err)
	}
	if err := os.Symlink(targetFile, filepath.Join(symDG, "overrides.json")); err != nil {
		t.Skipf("os.Symlink unavailable: %v", err)
	}
	_, err = checkConfigSymlinks(symRoot, "CONFIG_ERROR")
	assertConfigErr(t, err, "CONFIG_ERROR")
}

func TestSerializersAppBindingEffectiveRolesAndConfigToDict(t *testing.T) {
	root := t.TempDir()
	now := testOverrideNow
	raw := baseRepoRaw()
	raw["roles"] = map[string]any{"reviewer": map[string]any{"enabled": false, "options": map[string]any{"strict": true}}}
	cfg, err := ParseConfig(raw, root, ParseOptions{Now: &now, AppManifestLoader: weakeningManifestLoader})
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}

	effRoles := EffectiveRolesDict(cfg)
	revRole := effRoles["reviewer"].(map[string]any)
	if revRole["enabled"] != false {
		t.Errorf("effective reviewer enabled = %v, want false", revRole["enabled"])
	}
	forgeRole := effRoles["forge"].(map[string]any)
	if forgeRole["enabled"] != true {
		t.Errorf("effective forge enabled = %v, want true", forgeRole["enabled"])
	}

	dict := ConfigToDict(cfg)
	if dict["version"] != ConfigVersion || dict["kind"] != ProjectKindRepo || dict["repo"] != "acme/example" {
		t.Errorf("ConfigToDict header mismatch: %v", dict)
	}
	appsMap := dict["apps"].(map[string]any)
	ciDict := appsMap["ci"].(map[string]any)
	if ciDict["app"] != "check-app" || ciDict["enabled"] != false {
		t.Errorf("AppBindingToDict mismatch: %v", ciDict)
	}
}
