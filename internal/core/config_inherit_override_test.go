package core

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

var testOverrideNow = time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)

func boolPtr(b bool) *bool { return &b }

func weakeningManifestLoader(name string) (map[string]any, error) {
	if name == "check-app" {
		return map[string]any{
			"provides": []any{"reviewer"},
			"priority": 20,
			"option_weakening": map[string]any{
				"require_ci":  "false",
				"max_lines":   "increase",
				"min_reviews": "decrease",
				"allow_skip":  "true",
				"paths":       "subset_of_base",
				"required":    "superset_of_base",
				"mode":        "any_change",
				"note":        "never",
				"tier":        map[string]any{"mode": "rank", "order": []any{"strict", "normal", "relaxed"}},
			},
		}, nil
	}
	return testManifestsWithHooks(name)
}

func TestWorkspaceValidationAndMultiLevelLoadConfigInherit(t *testing.T) {
	tmp := t.TempDir()
	wsRoot := filepath.Join(tmp, "ws")
	repoRoot := filepath.Join(wsRoot, "services", "api")
	if err := os.MkdirAll(repoRoot, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	opts := ParseOptions{AppManifestLoader: weakeningManifestLoader}

	wsPayload := map[string]any{
		"version": 4,
		"kind":    "workspace",
		"apps": map[string]any{
			"ws": map[string]any{"app": "ws-app"},
			"ci": map[string]any{"app": "check-app", "max_lines": 500},
		},
		"repos": map[string]any{
			"services/api": map[string]any{
				"repo": "acme/api",
				"apps": map[string]any{"forge": map[string]any{"app": "forge-app"}},
			},
		},
	}
	wsCfg, err := ParseConfig(wsPayload, wsRoot, opts)
	if err != nil {
		t.Fatalf("ParseConfig workspace failed: %v", err)
	}
	if wsCfg.Kind != ProjectKindWorkspace {
		t.Errorf("wsCfg.Kind = %q, want workspace", wsCfg.Kind)
	}

	// Invalid child entry (nested kind) fails ParseConfig.
	badChild := map[string]any{
		"version": 4,
		"kind":    "workspace",
		"repos": map[string]any{
			"services/api": map[string]any{"kind": "repo", "repo": "acme/api"},
		},
	}
	_, err = ParseConfig(badChild, wsRoot, opts)
	assertConfigErr(t, err, "CONFIG_ERROR")

	if err := SaveConfigJSON(wsRoot, wsPayload); err != nil {
		t.Fatalf("SaveConfigJSON workspace: %v", err)
	}
	childPayload := map[string]any{
		"version": 4,
		"inherit": "../..",
		"roles":   map[string]any{"reviewer": map[string]any{"enabled": false}},
		"apps":    map[string]any{"ci": map[string]any{"max_lines": 300}},
	}
	if err := SaveConfigJSON(repoRoot, childPayload); err != nil {
		t.Fatalf("SaveConfigJSON child: %v", err)
	}

	cfg, err := LoadConfig(repoRoot, opts)
	if err != nil {
		t.Fatalf("LoadConfig inherited failed: %v", err)
	}
	if cfg.Kind != ProjectKindRepo || cfg.Repo != "acme/api" {
		t.Fatalf("inherited header mismatch: %+v", cfg)
	}
	var foundCI bool
	for _, b := range cfg.Apps {
		if b.ID == "ci" {
			foundCI = true
			if b.Enabled {
				t.Errorf("ci should be disabled by child reviewer role override")
			}
			if v, ok := b.Options["max_lines"].(float64); !ok || v != 300 {
				t.Errorf("ci max_lines = %#v, want 300", b.Options["max_lines"])
			}
		}
	}
	if !foundCI {
		t.Fatalf("expected inherited ci binding")
	}

	// Workspace with inherit: true rejected.
	badWS := map[string]any{"version": 4, "kind": "workspace", "inherit": true, "repos": map[string]any{}}
	_, err = ParseConfig(badWS, wsRoot, opts)
	assertConfigErr(t, err, "CONFIG_ERROR")

	// Excessive inherit depth (> 3) rejected.
	tooDeepRoot := filepath.Join(tmp, "a", "b", "c", "d")
	if err := os.MkdirAll(tooDeepRoot, 0o755); err != nil {
		t.Fatalf("MkdirAll tooDeepRoot: %v", err)
	}
	if err := SaveConfigJSON(tooDeepRoot, map[string]any{"version": 4, "inherit": "../../../.."}); err != nil {
		t.Fatalf("SaveConfigJSON tooDeepRoot: %v", err)
	}
	_, err = LoadConfig(tooDeepRoot, opts)
	assertConfigErr(t, err, "CONFIG_ERROR")
}

func TestIsWeakeningOverrideAllModesAndMissingBase(t *testing.T) {
	root := t.TempDir()
	now := testOverrideNow
	opts := ParseOptions{Now: &now, AppManifestLoader: weakeningManifestLoader}
	raw := baseRepoRaw()
	raw["apps"].(map[string]any)["ci"] = map[string]any{
		"app":        "check-app",
		"require_ci": true,
		"max_lines":  500,
		"allow_skip": false,
		"paths":      []any{"a", "b"},
		"required":   []any{"c"},
		"mode":       "strict",
		"tier":       "normal",
	}
	cfg, err := ParseConfig(raw, root, opts)
	if err != nil {
		t.Fatalf("ParseConfig base failed: %v", err)
	}

	// Non-weakening cases.
	nonWeak := []GateOverride{
		{ID: "s1", Apps: map[string]map[string]any{"ci": {"max_lines": 400, "note": "any"}}},
		{ID: "s2", Apps: map[string]map[string]any{"ci": {"tier": "strict"}}},
		{ID: "s3", Apps: map[string]map[string]any{"ci": {"paths": []any{"a"}}}},
		{ID: "s4", Apps: map[string]map[string]any{"ci": {"required": []any{"c", "d"}}}},
		{ID: "s5", Apps: map[string]map[string]any{"unknown-app": {"enabled": false}}},
	}
	for _, nw := range nonWeak {
		if IsWeakeningOverride(nw, cfg) {
			t.Errorf("override %s unexpectedly flagged as weakening", nw.ID)
		}
	}

	// Weakening cases (including missing base for directional modes and undeclared option).
	weak := []GateOverride{
		{ID: "w2", Apps: map[string]map[string]any{"ci": {"enabled": false}}},
		{ID: "w3", Apps: map[string]map[string]any{"ci": {"max_lines": 600}}},
		{ID: "w4", Apps: map[string]map[string]any{"ci": {"require_ci": false}}},
		{ID: "w5", Apps: map[string]map[string]any{"ci": {"allow_skip": true}}},
		{ID: "w6", Apps: map[string]map[string]any{"ci": {"paths": []any{"a", "z"}}}},
		{ID: "w7", Apps: map[string]map[string]any{"ci": {"required": []any{}}}},
		{ID: "w8", Apps: map[string]map[string]any{"ci": {"mode": "loose"}}},
		{ID: "w9", Apps: map[string]map[string]any{"ci": {"tier": "relaxed"}}},
		{ID: "w10", Apps: map[string]map[string]any{"ci": {"min_reviews": 1}}},
		{ID: "w11", Apps: map[string]map[string]any{"ci": {"undeclared_opt": 1}}},
		{ID: "w12", Roles: map[string]map[string]any{"reviewer": {"enabled": false}}},
	}
	for _, w := range weak {
		if !IsWeakeningOverride(w, cfg) {
			t.Errorf("override %s should be detected as weakening", w.ID)
		}
	}
}

func TestParseConfigOverrideValidationAndExpiry(t *testing.T) {
	root := t.TempDir()
	now := testOverrideNow
	opts := ParseOptions{Now: &now, RequireUnexpired: true, AppManifestLoader: weakeningManifestLoader}

	// Valid scoped weakening override with session hashed into session_sha256.
	raw := baseRepoRaw()
	raw["overrides"] = []any{
		map[string]any{
			"id":         "ovr-1",
			"scope":      map[string]any{"pr": 42, "session": "sess-abc"},
			"apps":       map[string]any{"ci": map[string]any{"max_lines": 700}},
			"reason":     "temporary waiver",
			"expires_at": now.Add(24 * time.Hour).Format(time.RFC3339),
		},
	}
	cfg, err := ParseConfig(raw, root, opts)
	if err != nil {
		t.Fatalf("ParseConfig valid override failed: %v", err)
	}
	if len(cfg.Overrides) != 1 || cfg.Overrides[0].SessionSHA256 == nil {
		t.Fatalf("unexpected parsed overrides: %+v", cfg.Overrides)
	}
	wantSHA := HashSessionID("sess-abc")
	if *cfg.Overrides[0].SessionSHA256 != wantSHA {
		t.Errorf("session_sha256 = %q, want %q", *cfg.Overrides[0].SessionSHA256, wantSHA)
	}
	dict := OverrideToDict(cfg.Overrides[0])
	scopeMap := dict["scope"].(map[string]any)
	if _, hasRawSess := scopeMap["session"]; hasRawSess {
		t.Errorf("OverrideToDict must strip raw session from scope")
	}
	if scopeMap["session_sha256"] != wantSHA {
		t.Errorf("OverrideToDict scope.session_sha256 mismatch: %v", scopeMap)
	}

	// Expired override rejected when RequireUnexpired=true, allowed when false.
	expiredRaw := baseRepoRaw()
	expiredRaw["overrides"] = []any{
		map[string]any{
			"id":         "ovr-exp",
			"scope":      map[string]any{"pr": 10},
			"apps":       map[string]any{"ci": map[string]any{"enabled": false}},
			"reason":     "expired",
			"expires_at": now.Add(-time.Hour).Format(time.RFC3339),
		},
	}
	_, err = ParseConfig(expiredRaw, root, opts)
	assertConfigErr(t, err, "CONFIG_ERROR")
	optsAllowExp := opts
	optsAllowExp.RequireUnexpired = false
	if _, err := ParseConfig(expiredRaw, root, optsAllowExp); err != nil {
		t.Fatalf("ParseConfig with RequireUnexpired=false failed on expired override: %v", err)
	}

	// Invalid overrides: missing expiry on weakening, wildcard weakening, TTL > 7d, duplicate ID.
	badOverrides := [][]any{
		{map[string]any{"id": "no-exp", "scope": map[string]any{"pr": 1}, "apps": map[string]any{"ci": map[string]any{"enabled": false}}, "reason": "r"}},
		{map[string]any{"id": "wild", "scope": map[string]any{"repo": "*", "pr": 1}, "apps": map[string]any{"ci": map[string]any{"enabled": false}}, "reason": "r", "expires_at": now.Add(time.Hour).Format(time.RFC3339)}},
		{map[string]any{"id": "too-long", "scope": map[string]any{"pr": 1}, "apps": map[string]any{"ci": map[string]any{"enabled": false}}, "reason": "r", "expires_at": now.Add(8 * 24 * time.Hour).Format(time.RFC3339)}},
		{
			map[string]any{"id": "dup", "scope": map[string]any{"repo": "acme/example"}, "apps": map[string]any{"ci": map[string]any{"max_lines": 400}}, "reason": "r1"},
			map[string]any{"id": "dup", "scope": map[string]any{"repo": "acme/example"}, "apps": map[string]any{"ci": map[string]any{"max_lines": 300}}, "reason": "r2"},
		},
	}
	for i, ovrs := range badOverrides {
		bad := baseRepoRaw()
		bad["overrides"] = ovrs
		if _, err := ParseConfig(bad, root, opts); err == nil {
			t.Errorf("badOverrides[%d] unexpectedly succeeded", i)
		}
	}
}

func TestIsWeakeningOverrideRuleMap(t *testing.T) {
	root := t.TempDir()
	now := testOverrideNow
	loader := func(name string) (map[string]any, error) {
		if name == "rulemap-app" {
			return map[string]any{
				"provides": []any{"reviewer"},
				"priority": 20,
				"option_weakening": map[string]any{
					"protected_paths":    "rule_map",
					"protected_branches": "rule_map",
				},
			}, nil
		}
		return testManifestsWithHooks(name)
	}
	opts := ParseOptions{Now: &now, AppManifestLoader: loader}
	raw := baseRepoRaw()
	raw["apps"].(map[string]any)["ci"] = map[string]any{
		"app": "rulemap-app",
		"protected_paths": map[string]any{
			"workflows": map[string]any{"enabled": true, "globs": []any{".github/workflows/**", "Makefile"}},
			"opt_rule":  map[string]any{"enabled": false, "globs": []any{"docs/**"}},
		},
	}
	cfg, err := ParseConfig(raw, root, opts)
	if err != nil {
		t.Fatalf("ParseConfig rule_map base failed: %v", err)
	}

	nonWeak := []GateOverride{
		{ID: "enable_false_to_true", Apps: map[string]map[string]any{"ci": {"protected_paths": map[string]any{
			"opt_rule": map[string]any{"enabled": true},
		}}}},
		{ID: "widen_globs", Apps: map[string]map[string]any{"ci": {"protected_paths": map[string]any{
			"workflows": map[string]any{"globs": []any{".github/workflows/**", "Makefile", "deploy/**"}},
		}}}},
		{ID: "add_new_rule_id", Apps: map[string]map[string]any{"ci": {"protected_paths": map[string]any{
			"secrets": map[string]any{"enabled": true, "globs": []any{"secrets/**"}},
		}}}},
		{ID: "no_base_valid", Apps: map[string]map[string]any{"ci": {"protected_branches": map[string]any{
			"main": map[string]any{"enabled": true, "globs": []any{"main"}},
		}}}},
	}
	for _, nw := range nonWeak {
		if IsWeakeningOverride(nw, cfg) {
			t.Errorf("rule_map override %s unexpectedly flagged as weakening", nw.ID)
		}
	}

	weak := []GateOverride{
		{ID: "disable_true_to_false", Apps: map[string]map[string]any{"ci": {"protected_paths": map[string]any{
			"workflows": map[string]any{"enabled": false},
		}}}},
		{ID: "enabled_null", Apps: map[string]map[string]any{"ci": {"protected_paths": map[string]any{
			"workflows": map[string]any{"enabled": nil},
		}}}},
		{ID: "globs_null", Apps: map[string]map[string]any{"ci": {"protected_paths": map[string]any{
			"workflows": map[string]any{"globs": nil},
		}}}},
		{ID: "rule_id_null", Apps: map[string]map[string]any{"ci": {"protected_paths": map[string]any{
			"workflows": nil,
		}}}},
		{ID: "narrow_globs", Apps: map[string]map[string]any{"ci": {"protected_paths": map[string]any{
			"workflows": map[string]any{"globs": []any{".github/workflows/**"}},
		}}}},
		{ID: "no_base_malformed_type", Apps: map[string]map[string]any{"ci": {"protected_branches": "not-a-map"}}},
		{ID: "no_base_malformed_rule_null", Apps: map[string]map[string]any{"ci": {"protected_branches": map[string]any{
			"main": nil,
		}}}},
		{ID: "no_base_malformed_disabled", Apps: map[string]map[string]any{"ci": {"protected_branches": map[string]any{
			"main": map[string]any{"enabled": false, "globs": []any{"main"}},
		}}}},
		{ID: "no_base_malformed_globs_null", Apps: map[string]map[string]any{"ci": {"protected_branches": map[string]any{
			"main": map[string]any{"enabled": true, "globs": nil},
		}}}},
	}
	for _, w := range weak {
		if !IsWeakeningOverride(w, cfg) {
			t.Errorf("rule_map override %s should be detected as weakening", w.ID)
		}
	}
}

func TestIsWeakeningOverrideObjectRecursive(t *testing.T) {
	root := t.TempDir()
	now := testOverrideNow
	loader := func(name string) (map[string]any, error) {
		if name == "obj-app" {
			return map[string]any{
				"provides": []any{"reviewer"},
				"priority": 20,
				"option_weakening": map[string]any{
					"policy": map[string]any{
						"mode": "object",
						"fields": map[string]any{
							"action": map[string]any{"mode": "rank", "order": []any{"deny", "ask", "allow"}},
							"globs":  "superset_of_base",
						},
					},
					"no_base_policy": map[string]any{
						"mode": "object",
						"fields": map[string]any{
							"action": map[string]any{"mode": "rank", "order": []any{"deny", "ask", "allow"}},
						},
					},
				},
			}, nil
		}
		return testManifestsWithHooks(name)
	}
	opts := ParseOptions{Now: &now, AppManifestLoader: loader}
	raw := baseRepoRaw()
	raw["apps"].(map[string]any)["ci"] = map[string]any{
		"app": "obj-app",
		"policy": map[string]any{
			"action": "ask",
			"globs":  []any{"a/**", "b/**"},
		},
	}
	cfg, err := ParseConfig(raw, root, opts)
	if err != nil {
		t.Fatalf("ParseConfig object base failed: %v", err)
	}

	nonWeak := []GateOverride{
		{ID: "ask_to_deny", Apps: map[string]map[string]any{"ci": {"policy": map[string]any{
			"action": "deny",
		}}}},
		{ID: "widen_nested_globs", Apps: map[string]map[string]any{"ci": {"policy": map[string]any{
			"action": "deny",
			"globs":  []any{"a/**", "b/**", "c/**"},
		}}}},
	}
	for _, nw := range nonWeak {
		if IsWeakeningOverride(nw, cfg) {
			t.Errorf("object override %s unexpectedly flagged as weakening", nw.ID)
		}
	}

	weak := []GateOverride{
		{ID: "ask_to_allow", Apps: map[string]map[string]any{"ci": {"policy": map[string]any{
			"action": "allow",
		}}}},
		{ID: "narrow_nested_globs", Apps: map[string]map[string]any{"ci": {"policy": map[string]any{
			"globs": []any{"a/**"},
		}}}},
		{ID: "unknown_subkey", Apps: map[string]map[string]any{"ci": {"policy": map[string]any{
			"action":      "deny",
			"unknown_key": true,
		}}}},
		{ID: "no_base_nested_rank", Apps: map[string]map[string]any{"ci": {"no_base_policy": map[string]any{
			"action": "deny",
		}}}},
	}
	for _, w := range weak {
		if !IsWeakeningOverride(w, cfg) {
			t.Errorf("object override %s should be detected as weakening", w.ID)
		}
	}
}

