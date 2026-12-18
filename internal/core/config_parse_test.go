package core

import (
	"os"
	"path/filepath"
	"testing"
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
		"version": 3,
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
	raw["pr_gate_required"] = false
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
	if cfg.Version != 3 || cfg.Kind != ProjectKindRepo || cfg.Repo != "acme/example" {
		t.Fatalf("unexpected header: %+v", cfg)
	}
	if cfg.DefaultBranch != "develop" || cfg.Gates.PRGateRequired {
		t.Errorf("default_branch=%q pr_gate_required=%v, want develop/false", cfg.DefaultBranch, cfg.Gates.PRGateRequired)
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
		"version": 3,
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

	// Non-empty deferred features fail closed rather than being silently ignored.
	deferred := []map[string]any{
		{"kind": "workspace", "repos": map[string]any{}},
		{"inherit": true},
		{"presets": []any{map[string]any{"name": "base"}}},
		{"path_rules": []any{map[string]any{"name": "docs", "when_all_files_match": []any{"docs/**"}}}},
		{"overrides": []any{map[string]any{"id": "o1"}}},
	}
	for i, extra := range deferred {
		raw := baseRepoRaw()
		for k, v := range extra {
			raw[k] = v
		}
		if _, err := ParseConfig(raw, root, opts); err == nil {
			t.Errorf("deferred[%d] unexpectedly succeeded without error", i)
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
	if cfg.Repo != "acme/example" || cfg.DefaultBranch != "main" || !cfg.Gates.PRGateRequired {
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
