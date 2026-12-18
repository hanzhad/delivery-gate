package core

import (
	"testing"
)

func testManifestsWithHooks(name string) (map[string]any, error) {
	if name == "hook-app" {
		return map[string]any{
			"provides": []any{"reviewer", "hooks"},
			"priority": 30,
			"default_hooks": []any{
				map[string]any{
					"id":      "pre-open",
					"stage":   "open_pr",
					"when":    "before",
					"mode":    "sync",
					"action":  "check",
					"options": map[string]any{"strict": true},
				},
			},
		}, nil
	}
	return testManifestLoader(name)
}

func TestParseConfigPresetsDepthCyclesAndForbiddenKeys(t *testing.T) {
	root := t.TempDir()
	chain := map[string]map[string]any{
		"org/p1":    {"version": 3, "presets": []any{map[string]any{"app": "org", "name": "p2"}}},
		"org/p2":    {"version": 3, "presets": []any{map[string]any{"app": "org", "name": "p3"}}},
		"org/p3":    {"version": 3, "apps": map[string]any{"forge": map[string]any{"app": "forge-app"}}},
		"org/p4":    {"version": 3, "presets": []any{map[string]any{"app": "org", "name": "p1"}}},
		"org/cyc":   {"version": 3, "presets": []any{map[string]any{"app": "org", "name": "cyc"}}},
		"org/bad":   {"version": 3, "overrides": []any{}},
		"org/v2":    {"version": 2, "apps": map[string]any{}},
		"local/loc": {"version": 3, "apps": map[string]any{"forge": map[string]any{"app": "forge-app"}}},
	}
	opts := ParseOptions{
		AppManifestLoader: testManifestsWithHooks,
		PresetLoader: func(app, name string) (map[string]any, error) {
			p := chain[app+"/"+name]
			if p == nil {
				return nil, NewConfigError("CONFIG_ERROR", "missing preset")
			}
			return p, nil
		},
	}

	okRaw := map[string]any{
		"version": 3,
		"kind":    "repo",
		"repo":    "acme/ex",
		"presets": []any{map[string]any{"app": "org", "name": "p1"}},
	}
	cfg, err := ParseConfig(okRaw, root, opts)
	if err != nil {
		t.Fatalf("ParseConfig preset chain failed: %v", err)
	}
	if len(cfg.Presets) != 3 || cfg.Presets[0].Name != "p3" || cfg.Presets[1].Name != "p2" || cfg.Presets[2].Name != "p1" {
		t.Errorf("preset expansion order = %+v, want [p3 p2 p1]", cfg.Presets)
	}

	// Default app is "local" when omitted.
	locRaw := map[string]any{
		"version": 3,
		"kind":    "repo",
		"repo":    "acme/ex",
		"presets": []any{map[string]any{"name": "loc"}},
	}
	locCfg, err := ParseConfig(locRaw, root, opts)
	if err != nil || len(locCfg.Presets) != 1 || locCfg.Presets[0].App != "local" {
		t.Fatalf("local preset failed: cfg=%+v err=%v", locCfg.Presets, err)
	}

	// Missing PresetLoader fails closed.
	_, err = ParseConfig(okRaw, root, ParseOptions{AppManifestLoader: testManifestsWithHooks})
	assertConfigErr(t, err, "CONFIG_ERROR")

	for _, bad := range []string{"p4", "cyc", "bad", "v2"} {
		badRaw := map[string]any{
			"version": 3,
			"kind":    "repo",
			"repo":    "acme/ex",
			"presets": []any{map[string]any{"app": "org", "name": bad}},
		}
		_, err := ParseConfig(badRaw, root, opts)
		assertConfigErr(t, err, "CONFIG_ERROR")
	}
}

func TestParseConfigHooksPathRulesAndMultiLayerRoles(t *testing.T) {
	root := t.TempDir()
	presets := map[string]map[string]any{
		"org/base": {
			"version": 3,
			"apps": map[string]any{
				"forge": map[string]any{"app": "forge-app"},
				"hk":    map[string]any{"app": "hook-app", "threshold": 10},
			},
			"path_rules": []any{
				map[string]any{
					"name":                 "docs",
					"when_all_files_match": []any{"docs/**"},
					"apps":                 map[string]any{"hk": map[string]any{"enabled": false}},
				},
				map[string]any{
					"name":                 "temp",
					"when_all_files_match": []any{"tmp/**"},
					"apps":                 map[string]any{"hk": map[string]any{"enabled": false}},
				},
			},
		},
	}
	opts := ParseOptions{
		AppManifestLoader: testManifestsWithHooks,
		PresetLoader:      func(a, n string) (map[string]any, error) { return presets[a+"/"+n], nil },
	}
	raw := map[string]any{
		"version": 3,
		"kind":    "repo",
		"repo":    "acme/ex",
		"presets": []any{map[string]any{"app": "org", "name": "base"}},
		"roles":   map[string]any{"reviewer": map[string]any{"enabled": false, "options": map[string]any{"from_role": true}}},
		"apps": map[string]any{
			"hk": map[string]any{
				"threshold": 20,
				"hooks": []any{
					map[string]any{"id": "pre-open", "options": map[string]any{"extra": 1}},
					map[string]any{"stage": "merge", "when": "after", "mode": "async", "action": "notify"},
				},
			},
		},
		"path_rules": []any{
			map[string]any{
				"name":  "docs",
				"roles": map[string]any{"reviewer": map[string]any{"enabled": false}},
			},
			map[string]any{"name": "temp", "enabled": false},
		},
	}
	cfg, err := ParseConfig(raw, root, opts)
	if err != nil {
		t.Fatalf("ParseConfig hooks/path_rules failed: %v", err)
	}
	var hkBinding *AppBinding
	for i := range cfg.Apps {
		if cfg.Apps[i].ID == "hk" {
			hkBinding = &cfg.Apps[i]
		}
	}
	if hkBinding == nil {
		t.Fatalf("expected hk binding")
	}
	if hkBinding.Enabled {
		t.Errorf("hk should be disabled by subsequent-layer reviewer role")
	}
	if hkBinding.Options["threshold"] != 20 || hkBinding.Options["from_role"] != true {
		t.Errorf("multi-layer options mismatch: %v", hkBinding.Options)
	}
	if len(hkBinding.Hooks) != 2 {
		t.Fatalf("expected 2 merged hooks on hk, got %+v", hkBinding.Hooks)
	}
	if hkBinding.Hooks[0].Options["strict"] != true || hkBinding.Hooks[0].Options["extra"] != 1 {
		t.Errorf("merged hook options mismatch: %v", hkBinding.Hooks[0].Options)
	}
	if hkBinding.Hooks[1].App != "hook-app" || hkBinding.Hooks[1].Stage != "merge" {
		t.Errorf("second hook mismatch: %+v", hkBinding.Hooks[1])
	}
	if len(cfg.PathRules) != 1 || cfg.PathRules[0].Name != "docs" {
		t.Fatalf("expected 1 path_rule (temp removed), got %+v", cfg.PathRules)
	}
	if len(cfg.PathRules[0].Apps) != 1 || len(cfg.PathRules[0].Roles) != 1 {
		t.Errorf("expected merged apps and roles on docs path_rule: %+v", cfg.PathRules[0])
	}

	// Invalid hook stage and empty path_rule rejected.
	badStage := baseRepoRaw()
	badStage["apps"].(map[string]any)["ci"].(map[string]any)["hooks"] = []any{
		map[string]any{"stage": "post_commit", "when": "before", "mode": "sync", "action": "run"},
	}
	_, err = ParseConfig(badStage, root, opts)
	assertConfigErr(t, err, "CONFIG_ERROR")

	badRule := baseRepoRaw()
	badRule["path_rules"] = []any{map[string]any{"name": "empty", "when_all_files_match": []any{"docs/**"}}}
	_, err = ParseConfig(badRule, root, opts)
	assertConfigErr(t, err, "CONFIG_ERROR")
}

func TestPathRuleFlatKeyOverridesEarlierExplicitOptions(t *testing.T) {
	root := t.TempDir()
	presets := map[string]map[string]any{
		"org/base": {
			"version": 3,
			"apps": map[string]any{
				"forge": map[string]any{"app": "forge-app"},
				"ci":    map[string]any{"app": "check-app"},
			},
			"path_rules": []any{
				map[string]any{
					"name":                 "docs",
					"when_all_files_match": []any{"docs/**"},
					"apps":                 map[string]any{"ci": map[string]any{"options": map[string]any{"max_lines": 100}}},
					"roles":                map[string]any{"reviewer": map[string]any{"options": map[string]any{"max_lines": 100}}},
				},
			},
		},
	}
	opts := ParseOptions{
		AppManifestLoader: testManifestsWithHooks,
		PresetLoader:      func(a, n string) (map[string]any, error) { return presets[a+"/"+n], nil },
	}
	raw := map[string]any{
		"version": 3,
		"kind":    "repo",
		"repo":    "acme/ex",
		"presets": []any{map[string]any{"app": "org", "name": "base"}},
		"path_rules": []any{
			map[string]any{
				"name":  "docs",
				"apps":  map[string]any{"ci": map[string]any{"max_lines": 200}},
				"roles": map[string]any{"reviewer": map[string]any{"max_lines": 200}},
			},
		},
	}
	cfg, err := ParseConfig(raw, root, opts)
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}
	if len(cfg.PathRules) != 1 {
		t.Fatalf("len(PathRules) = %d, want 1", len(cfg.PathRules))
	}
	appOpts, ok := cfg.PathRules[0].Apps["ci"]["options"].(map[string]any)
	if !ok || appOpts["max_lines"] != 200 {
		t.Errorf("path_rule apps.ci.options.max_lines = %v, want 200", cfg.PathRules[0].Apps["ci"])
	}
	roleOpts, ok := cfg.PathRules[0].Roles["reviewer"]["options"].(map[string]any)
	if !ok || roleOpts["max_lines"] != 200 {
		t.Errorf("path_rule roles.reviewer.options.max_lines = %v, want 200", cfg.PathRules[0].Roles["reviewer"])
	}
}
