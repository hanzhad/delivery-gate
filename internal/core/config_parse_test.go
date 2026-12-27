package core

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testManifests() map[string]map[string]any {
	return map[string]map[string]any{
		"ws-app": {
			"provides":  []any{"workspace"},
			"singleton": true,
			"priority":  50,
		},
		"forge-app": {
			"provides":  []any{"forge"},
			"singleton": true,
			"priority":  60,
		},
		"check-app": {
			"provides": []any{"reviewer"},
			"priority": 20,
			"option_weakening": map[string]any{
				"require_ci": "false",
				"max_lines":  "increase",
				"tier":       map[string]any{"mode": "rank", "order": []any{"strict", "normal", "relaxed"}},
			},
		},
		"policy-app": {
			"provides":              []any{"reviewer", "hooks"},
			"priority":              950,
			"run_last":              true,
			"evaluates_on_findings": true,
		},
		"bad-harness": {
			"provides": []any{"harness"},
		},
		"bad-weakening": {
			"provides":         []any{"reviewer"},
			"option_weakening": map[string]any{"k": "invalid_mode"},
		},
		"bad-rank": {
			"provides":         []any{"reviewer"},
			"option_weakening": map[string]any{"k": map[string]any{"mode": "rank", "order": []any{}}},
		},
	}
}

func testManifestLoader(name string) (map[string]any, error) {
	m := testManifests()[name]
	if m == nil {
		return nil, NewConfigError("CONFIG_ERROR", "missing manifest: "+name)
	}
	return m, nil
}

func baseRepoRaw() map[string]any {
	return map[string]any{
		"version": 4,
		"kind":    "repo",
		"repo":    "acme/example",
		"apps": map[string]any{
			"ws":    map[string]any{"app": "ws-app"},
			"forge": map[string]any{"app": "forge-app"},
			"ci":    map[string]any{"app": "check-app", "require_ci": true, "max_lines": 500},
		},
	}
}

func baseParseOpts() ParseOptions {
	return ParseOptions{AppManifestLoader: testManifestLoader}
}

func TestParseConfigFlatOptionsExplicitPrecedenceAndOrdering(t *testing.T) {
	root := t.TempDir()
	raw := baseRepoRaw()
	raw["default_branch"] = "develop"
	raw["apps"].(map[string]any)["policy"] = map[string]any{"app": "policy-app"}
	raw["apps"].(map[string]any)["ci"] = map[string]any{
		"app":        "check-app",
		"require_ci": false,
		"flat_only":  "yes",
		"options":    map[string]any{"require_ci": true, "nested": 2},
	}

	cfg, err := ParseConfig(raw, root, baseParseOpts())
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}
	if cfg.Version != 4 || cfg.Kind != ProjectKindRepo || cfg.Repo != "acme/example" {
		t.Fatalf("unexpected header: %+v", cfg)
	}
	if cfg.DefaultBranch != "develop" {
		t.Errorf("default_branch=%q, want develop", cfg.DefaultBranch)
	}
	if len(cfg.Apps) != 4 {
		t.Fatalf("len(cfg.Apps) = %d, want 4", len(cfg.Apps))
	}
	wantOrder := []string{"ci", "ws", "forge", "policy"}
	for i, want := range wantOrder {
		if cfg.Apps[i].ID != want {
			t.Errorf("app[%d].ID = %q, want %q", i, cfg.Apps[i].ID, want)
		}
	}
	ci := cfg.Apps[0]
	if ci.Options["require_ci"] != true || ci.Options["flat_only"] != "yes" || ci.Options["nested"] != 2 {
		t.Errorf("explicit options precedence failed: %v", ci.Options)
	}
	if ci.OptionWeakening["max_lines"] != "increase" {
		t.Errorf("option_weakening not preserved: %v", ci.OptionWeakening)
	}
	policy := cfg.Apps[3]
	if !policy.RunLast || !policy.EvaluatesOnFindings || policy.Priority != 950 {
		t.Errorf("policy manifest metadata mismatch: %+v", policy)
	}
}

func TestParseConfigManifestValidationAndMissingLoader(t *testing.T) {
	root := t.TempDir()

	// Missing loader fails closed.
	_, err := ParseConfig(baseRepoRaw(), root, ParseOptions{})
	assertConfigErr(t, err, "CONFIG_ERROR")

	// Unknown app manifest fails closed.
	unknownApp := baseRepoRaw()
	unknownApp["apps"].(map[string]any)["x"] = map[string]any{"app": "no-such-app"}
	_, err = ParseConfig(unknownApp, root, baseParseOpts())
	assertConfigErr(t, err, "CONFIG_ERROR")

	// Harness role, invalid weakening mode, and empty rank order fail closed.
	for _, appName := range []string{"bad-harness", "bad-weakening", "bad-rank"} {
		raw := baseRepoRaw()
		raw["apps"].(map[string]any)["bad"] = map[string]any{"app": appName}
		_, err := ParseConfig(raw, root, baseParseOpts())
		assertConfigErr(t, err, "CONFIG_ERROR")
	}
}

func TestParseConfigRolesLayeringAndDisablement(t *testing.T) {
	root := t.TempDir()
	raw := baseRepoRaw()
	raw["roles"] = map[string]any{
		"reviewer": map[string]any{
			"enabled": false,
			"options": map[string]any{"note": "from-role", "max_lines": 100},
		},
	}
	cfg, err := ParseConfig(raw, root, baseParseOpts())
	if err != nil {
		t.Fatalf("ParseConfig roleDisabled failed: %v", err)
	}
	if ro, ok := cfg.Roles["reviewer"]; !ok || ro.Enabled == nil || *ro.Enabled {
		t.Fatalf("expected disabled reviewer role override, got %+v", cfg.Roles)
	}
	var foundCI bool
	for _, b := range cfg.Apps {
		if b.ID == "ci" {
			foundCI = true
			if b.Enabled {
				t.Errorf("ci should be disabled by reviewer role")
			}
			if b.Options["note"] != "from-role" {
				t.Errorf("ci should inherit role option note='from-role', got %v", b.Options)
			}
			if b.Options["max_lines"] != 500 {
				t.Errorf("app option max_lines=500 should override role option, got %v", b.Options["max_lines"])
			}
		}
	}
	if !foundCI {
		t.Fatalf("expected ci binding in parsed config")
	}
}

func TestParseConfigCardinalityAndVersionGuards(t *testing.T) {
	root := t.TempDir()
	opts := baseParseOpts()

	// Missing forge fails for repo config.
	noForge := map[string]any{
		"version": 4,
		"kind":    "repo",
		"repo":    "acme/example",
		"apps":    map[string]any{"ws": map[string]any{"app": "ws-app"}},
	}
	_, err := ParseConfig(noForge, root, opts)
	assertConfigErr(t, err, "CONFIG_ERROR")

	// Duplicate enabled singleton app fails.
	dupSingleton := baseRepoRaw()
	dupSingleton["apps"].(map[string]any)["ws2"] = map[string]any{"app": "ws-app"}
	_, err = ParseConfig(dupSingleton, root, opts)
	assertConfigErr(t, err, "CONFIG_ERROR")

	// Disabled duplicate singleton app succeeds.
	dupSingleton["apps"].(map[string]any)["ws2"] = map[string]any{"app": "ws-app", "enabled": false}
	if _, err := ParseConfig(dupSingleton, root, opts); err != nil {
		t.Fatalf("disabled duplicate singleton unexpectedly failed: %v", err)
	}

	// Legacy versions and bad types rejected.
	for _, badVer := range []any{1, 2, "3", true} {
		raw := baseRepoRaw()
		raw["version"] = badVer
		_, err := ParseConfig(raw, root, opts)
		assertConfigErr(t, err, "CONFIG_ERROR")
	}

	// Unknown top-level key rejected.
	unknownKey := baseRepoRaw()
	unknownKey["extra_unknown"] = 1
	_, err = ParseConfig(unknownKey, root, opts)
	assertConfigErr(t, err, "CONFIG_ERROR")

	// Missing repo slug fails.
	noRepo := baseRepoRaw()
	delete(noRepo, "repo")
	_, err = ParseConfig(noRepo, root, opts)
	assertConfigErr(t, err, "CONFIG_ERROR")

	// Invalid workspace (missing repos), bad inherit syntax, and incomplete override fail closed.
	invalidExtras := []map[string]any{
		{"kind": "workspace"},
		{"inherit": "../bad"},
		{"overrides": []any{map[string]any{"id": "o1"}}},
	}
	for i, extra := range invalidExtras {
		raw := baseRepoRaw()
		for k, v := range extra {
			raw[k] = v
		}
		if _, err := ParseConfig(raw, root, opts); err == nil {
			t.Errorf("invalidExtras[%d] unexpectedly succeeded without error", i)
		}
	}
}

func TestLoadConfigRoundTripAndSymlinkRejection(t *testing.T) {
	root := t.TempDir()
	raw := baseRepoRaw()
	raw["inherit"] = false
	if err := SaveConfigJSON(root, raw); err != nil {
		t.Fatalf("SaveConfigJSON failed: %v", err)
	}

	cfg, err := LoadConfig(root, baseParseOpts())
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}
	if cfg.Repo != "acme/example" || cfg.DefaultBranch != "main" {
		t.Errorf("unexpected loaded config: %+v", cfg)
	}
	if len(cfg.Apps) != 3 {
		t.Fatalf("len(cfg.Apps) = %d, want 3", len(cfg.Apps))
	}

	// Missing config.json fails.
	_, err = LoadConfig(t.TempDir(), baseParseOpts())
	assertConfigErr(t, err, "CONFIG_ERROR")

	// Symlinked config.json rejected.
	symRoot := filepath.Join(t.TempDir(), "sym-repo")
	dgDir := filepath.Join(symRoot, ".delivery-gate")
	if err := os.MkdirAll(dgDir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if err := os.Symlink(filepath.Join(root, ".delivery-gate", "config.json"), filepath.Join(dgDir, "config.json")); err == nil {
		_, err := LoadConfig(symRoot, baseParseOpts())
		assertConfigErr(t, err, "CONFIG_ERROR")
	}
}

func assertDescriptiveConfigErr(t *testing.T, err error, label string, forbiddenExact []string, wantAnySubstr []string) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: expected *ConfigError, got nil", label)
	}
	var ce *ConfigError
	if !errors.As(err, &ce) {
		t.Fatalf("%s: expected *ConfigError, got %T: %v", label, err, err)
	}
	msg := strings.TrimSpace(ce.Message)
	for _, bad := range forbiddenExact {
		if msg == bad {
			t.Errorf("%s: got cryptic error message %q, want descriptive message", label, msg)
		}
	}
	low := strings.ToLower(msg)
	matched := false
	for _, sub := range wantAnySubstr {
		if strings.Contains(low, strings.ToLower(sub)) {
			matched = true
			break
		}
	}
	if !matched {
		t.Errorf("%s: error message %q does not contain any of %v", label, msg, wantAnySubstr)
	}
}

func TestConfigParseAndOverrideDescriptiveErrors(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	opts := baseParseOpts()
	opts.Now = &now
	opts.RequireUnexpired = true

	// ParseGlobalConfig: unknown top-level key and unsupported version.
	_, err := ParseGlobalConfig(map[string]any{"version": 4, "bogus_key": true}, opts)
	assertDescriptiveConfigErr(t, err, "global unknown key", []string{"hdr"}, []string{"unknown", "bogus_key", "key"})

	_, err = ParseGlobalConfig(map[string]any{"version": 99}, opts)
	assertDescriptiveConfigErr(t, err, "global unsupported version", []string{"hdr"}, []string{"version"})

	// ParseConfig: unsupported version, invalid kind, non-string kind, unknown key, non-map apps.
	badVer := baseRepoRaw()
	badVer["version"] = 99
	_, err = ParseConfig(badVer, "/repo", opts)
	assertDescriptiveConfigErr(t, err, "repo unsupported version", []string{"hdr"}, []string{"version"})

	badKind := baseRepoRaw()
	badKind["kind"] = "invalid"
	_, err = ParseConfig(badKind, "/repo", opts)
	assertDescriptiveConfigErr(t, err, "repo invalid kind", []string{"hdr"}, []string{"kind"})

	nonStrKind := baseRepoRaw()
	nonStrKind["kind"] = 42
	_, err = ParseConfig(nonStrKind, "/repo", opts)
	assertDescriptiveConfigErr(t, err, "repo non-string kind", []string{"hdr"}, []string{"kind"})

	unkKey := baseRepoRaw()
	unkKey["extra_field"] = 1
	_, err = ParseConfig(unkKey, "/repo", opts)
	assertDescriptiveConfigErr(t, err, "repo unknown key", []string{"hdr"}, []string{"unknown", "extra_field", "key"})

	badApps := baseRepoRaw()
	badApps["apps"] = "not-a-map"
	_, err = ParseConfig(badApps, "/repo", opts)
	assertDescriptiveConfigErr(t, err, "repo non-map apps", []string{"a", "bad a", "bad apps"}, []string{"apps"})

	// Override validation: missing expires_at, expired, exceeds MaxOverrideTTL, empty scope, unknown scope key.
	missingExp := baseRepoRaw()
	missingExp["overrides"] = []any{map[string]any{
		"id": "ovr-no-exp", "reason": "test", "scope": map[string]any{"pr": 7}, "apps": map[string]any{"ci": map[string]any{"enabled": false}},
	}}
	_, err = ParseConfig(missingExp, "/repo", opts)
	assertDescriptiveConfigErr(t, err, "override missing expires_at", []string{"exp"}, []string{"expires_at", "expir"})

	pastExp := baseRepoRaw()
	pastExp["overrides"] = []any{map[string]any{
		"id": "ovr-past", "reason": "test", "scope": map[string]any{"pr": 7}, "apps": map[string]any{"ci": map[string]any{"enabled": false}},
		"expires_at": now.Add(-time.Minute).Format(time.RFC3339),
	}}
	_, err = ParseConfig(pastExp, "/repo", opts)
	assertDescriptiveConfigErr(t, err, "override expired", []string{"exp"}, []string{"expires_at", "expir"})

	farExp := baseRepoRaw()
	farExp["overrides"] = []any{map[string]any{
		"id": "ovr-far", "reason": "test", "scope": map[string]any{"pr": 7}, "apps": map[string]any{"ci": map[string]any{"enabled": false}},
		"expires_at": now.Add(MaxOverrideTTL + time.Hour).Format(time.RFC3339),
	}}
	_, err = ParseConfig(farExp, "/repo", opts)
	assertDescriptiveConfigErr(t, err, "override exceeds TTL", []string{"exp"}, []string{"expires_at", "expir", "ttl"})

	emptyScope := baseRepoRaw()
	emptyScope["overrides"] = []any{map[string]any{
		"id": "ovr-empty-scope", "reason": "test", "scope": map[string]any{}, "apps": map[string]any{"ci": map[string]any{"enabled": false}},
		"expires_at": now.Add(time.Hour).Format(time.RFC3339),
	}}
	_, err = ParseConfig(emptyScope, "/repo", opts)
	assertDescriptiveConfigErr(t, err, "override empty scope", []string{"ovr-empty-scope", "bad scope"}, []string{"scope"})

	badScopeKey := baseRepoRaw()
	badScopeKey["overrides"] = []any{map[string]any{
		"id": "ovr-bad-scope", "reason": "test", "scope": map[string]any{"unknown_k": "v"}, "apps": map[string]any{"ci": map[string]any{"enabled": false}},
		"expires_at": now.Add(time.Hour).Format(time.RFC3339),
	}}
	_, err = ParseConfig(badScopeKey, "/repo", opts)
	assertDescriptiveConfigErr(t, err, "override unknown scope key", []string{"ovr-bad-scope", "bad scope"}, []string{"scope"})
}

func equalStrSlice(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range want {
		if got[i] != want[i] {
			return false
		}
	}
	return true
}

func TestParseConfigAllowedBaseBranchesValidationPresetMergeAndDict(t *testing.T) {
	root := t.TempDir()

	// Valid allowed_base_branches parses and serializes via ConfigToDict.
	raw := baseRepoRaw()
	raw["allowed_base_branches"] = []any{"epic/**", "release/v1"}
	cfg, err := ParseConfig(raw, root, baseParseOpts())
	if err != nil {
		t.Fatalf("ParseConfig(allowed_base_branches) failed: %v", err)
	}
	dict := ConfigToDict(cfg)
	rawAllowed, exists := dict["allowed_base_branches"]
	if !exists {
		t.Fatalf("ConfigToDict missing allowed_base_branches key: %v", dict)
	}
	if got := toStrSlice(rawAllowed); !equalStrSlice(got, []string{"epic/**", "release/v1"}) {
		t.Errorf("ConfigToDict allowed_base_branches = %v, want [epic/** release/v1]", got)
	}

	// Default config without allowed_base_branches still exposes empty slice in ConfigToDict.
	defaultCfg, err := ParseConfig(baseRepoRaw(), root, baseParseOpts())
	if err != nil {
		t.Fatalf("ParseConfig(default) failed: %v", err)
	}
	defaultDict := ConfigToDict(defaultCfg)
	rawDefaultAllowed, exists := defaultDict["allowed_base_branches"]
	if !exists {
		t.Fatalf("ConfigToDict missing allowed_base_branches key when omitted: %v", defaultDict)
	}
	if got := toStrSlice(rawDefaultAllowed); len(got) != 0 {
		t.Errorf("ConfigToDict default allowed_base_branches = %v, want empty", got)
	}

	// Invalid entries fail closed with CONFIG_ERROR.
	invalidValues := []struct {
		name string
		val  any
	}{
		{"non_list", "epic/**"},
		{"non_string_entry", []any{123}},
		{"empty_string", []any{""}},
		{"whitespace_only", []any{"   "}},
		{"embedded_space", []any{"epic/foo bar"}},
		{"tab_char", []any{"epic/\tfoo"}},
		{"nul_control_char", []any{"epic/\x00foo"}},
		{"newline_control_char", []any{"epic/\nfoo"}},
		{"malformed_glob_bracket", []any{"epic/[unclosed"}},
		{"leading_slash", []any{"/epic/**"}},
		{"backslash", []any{"epic\\**"}},
		{"dotdot", []any{"../epic"}},
	}
	for _, tc := range invalidValues {
		bad := baseRepoRaw()
		bad["allowed_base_branches"] = tc.val
		if _, err := ParseConfig(bad, root, baseParseOpts()); err == nil {
			t.Errorf("ParseConfig(%s=%#v) unexpectedly succeeded", tc.name, tc.val)
		} else {
			assertConfigErr(t, err, "CONFIG_ERROR")
		}
	}

	// Preset allowed_base_branches inherits when omitted and merges into project config.
	presetLoader := func(app, name string) (map[string]any, error) {
		if app == "official" && name == "epic-base" {
			return map[string]any{
				"version":               4,
				"allowed_base_branches": []any{"epic/**", "shared/base"},
				"apps": map[string]any{
					"forge": map[string]any{"app": "forge-app"},
				},
			}, nil
		}
		return nil, NewConfigError("CONFIG_ERROR", "unknown preset")
	}
	presetOpts := ParseOptions{
		AppManifestLoader: testManifestLoader,
		PresetLoader:      presetLoader,
	}

	// Inherit from preset when project omits allowed_base_branches.
	fromPreset := map[string]any{
		"version": 4,
		"kind":    "repo",
		"repo":    "acme/example",
		"presets": []any{map[string]any{"app": "official", "name": "epic-base"}},
	}
	cfgInherited, err := ParseConfig(fromPreset, root, presetOpts)
	if err != nil {
		t.Fatalf("ParseConfig(preset inherit) failed: %v", err)
	}
	if got := toStrSlice(ConfigToDict(cfgInherited)["allowed_base_branches"]); !equalStrSlice(got, []string{"epic/**", "shared/base"}) {
		t.Errorf("preset inherited allowed_base_branches = %v, want [epic/** shared/base]", got)
	}

	// Merge preset and project allowed_base_branches with deduplication.
	mergedRaw := map[string]any{
		"version":               4,
		"kind":                  "repo",
		"repo":                  "acme/example",
		"presets":               []any{map[string]any{"app": "official", "name": "epic-base"}},
		"allowed_base_branches": []any{"shared/base", "release/*"},
	}
	cfgMerged, err := ParseConfig(mergedRaw, root, presetOpts)
	if err != nil {
		t.Fatalf("ParseConfig(preset merge) failed: %v", err)
	}
	if got := toStrSlice(ConfigToDict(cfgMerged)["allowed_base_branches"]); !equalStrSlice(got, []string{"epic/**", "shared/base", "release/*"}) {
		t.Errorf("merged allowed_base_branches = %v, want [epic/** shared/base release/*]", got)
	}
}

func TestMergePathRulesSameNamePreservesAppsAndRolesFromMultiplePresets(t *testing.T) {
	root := t.TempDir()
	presetLoader := func(app, name string) (map[string]any, error) {
		switch app + "/" + name {
		case "official/preset-a":
			return map[string]any{
				"version": 4,
				"apps": map[string]any{
					"forge": map[string]any{"app": "forge-app"},
					"ci":    map[string]any{"app": "check-app", "require_ci": true},
				},
				"path_rules": []any{
					map[string]any{
						"name":                 "docs-only",
						"when_all_files_match": []any{"**/*.md"},
						"apps": map[string]any{
							"ci": map[string]any{"enabled": false, "require_ci": false},
						},
						"roles": map[string]any{
							"reviewer": map[string]any{"enabled": false},
						},
					},
				},
			}, nil
		case "official/preset-b":
			return map[string]any{
				"version": 4,
				"apps": map[string]any{
					"lint": map[string]any{"app": "check-app", "max_lines": 500},
				},
				"path_rules": []any{
					map[string]any{
						"name":                 "docs-only",
						"when_all_files_match": []any{"**/*.md", "docs/**"},
						"apps": map[string]any{
							"lint": map[string]any{"enabled": false},
							"ci":   map[string]any{"max_lines": 900},
						},
						"roles": map[string]any{
							"tracker": map[string]any{"enabled": false},
						},
					},
				},
			}, nil
		}
		return nil, NewConfigError("CONFIG_ERROR", "unknown preset")
	}
	opts := ParseOptions{
		AppManifestLoader: testManifestLoader,
		PresetLoader:      presetLoader,
	}
	raw := map[string]any{
		"version": 4,
		"kind":    "repo",
		"repo":    "acme/example",
		"presets": []any{
			map[string]any{"app": "official", "name": "preset-a"},
			map[string]any{"app": "official", "name": "preset-b"},
		},
	}
	cfg, err := ParseConfig(raw, root, opts)
	if err != nil {
		t.Fatalf("ParseConfig multi-preset path_rules failed: %v", err)
	}
	if len(cfg.PathRules) != 1 || cfg.PathRules[0].Name != "docs-only" {
		t.Fatalf("PathRules = %+v, want single merged docs-only rule", cfg.PathRules)
	}
	pr := cfg.PathRules[0]
	if _, hasCI := pr.Apps["ci"]; !hasCI {
		t.Fatalf("merged docs-only missing preset-a app delta 'ci': %+v", pr.Apps)
	}
	if _, hasLint := pr.Apps["lint"]; !hasLint {
		t.Fatalf("merged docs-only missing preset-b app delta 'lint': %+v", pr.Apps)
	}
	if ciEn, _ := pr.Apps["ci"]["enabled"].(bool); ciEn {
		t.Errorf("merged docs-only ci.enabled = %v, want false from preset-a", pr.Apps["ci"]["enabled"])
	}
	ciOpts, _ := pr.Apps["ci"]["options"].(map[string]any)
	if ciOpts["require_ci"] != false || ciOpts["max_lines"] != 900 {
		t.Errorf("merged docs-only ci.options = %#v, want require_ci=false and max_lines=900", ciOpts)
	}
	if _, hasReviewer := pr.Roles["reviewer"]; !hasReviewer {
		t.Fatalf("merged docs-only missing preset-a role delta 'reviewer': %+v", pr.Roles)
	}
	if _, hasTracker := pr.Roles["tracker"]; !hasTracker {
		t.Fatalf("merged docs-only missing preset-b role delta 'tracker': %+v", pr.Roles)
	}
}

func TestValidateAppsMapRejectsUnsafeRuleMapGlobs(t *testing.T) {
	root := t.TempDir()
	// Valid relative globs inside protected_paths and protected_branches succeed.
	validRaw := baseRepoRaw()
	validRaw["apps"].(map[string]any)["ci"] = map[string]any{
		"app": "check-app",
		"protected_paths": map[string]any{
			"workflows": map[string]any{"enabled": true, "globs": []any{".github/workflows/**"}},
		},
		"protected_branches": map[string]any{
			"release": map[string]any{"enabled": true, "globs": []any{"release/*"}},
		},
	}
	if _, err := ParseConfig(validRaw, root, baseParseOpts()); err != nil {
		t.Fatalf("ParseConfig valid rule_map globs failed: %v", err)
	}

	badGlobs := []struct {
		name string
		glob string
	}{
		{"leading_slash", "/abs/path/**"},
		{"dotdot", "../escape/**"},
		{"backslash", `dir\file.go`},
		{"empty", ""},
	}
	for _, field := range []string{"protected_paths", "protected_branches"} {
		for _, tc := range badGlobs {
			t.Run(field+"_"+tc.name, func(t *testing.T) {
				bad := baseRepoRaw()
				bad["apps"].(map[string]any)["ci"] = map[string]any{
					"app": "check-app",
					field: map[string]any{
						"r1": map[string]any{"enabled": true, "globs": []any{tc.glob}},
					},
				}
				_, err := ParseConfig(bad, root, baseParseOpts())
				assertConfigErr(t, err, "CONFIG_ERROR")
			})
		}
	}
}


