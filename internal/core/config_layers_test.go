package core

import (
	"slices"
	"strings"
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
		"org/p1":    {"version": 4, "presets": []any{map[string]any{"app": "org", "name": "p2"}}},
		"org/p2":    {"version": 4, "presets": []any{map[string]any{"app": "org", "name": "p3"}}},
		"org/p3":    {"version": 4, "apps": map[string]any{"forge": map[string]any{"app": "forge-app"}}},
		"org/p4":    {"version": 4, "presets": []any{map[string]any{"app": "org", "name": "p1"}}},
		"org/cyc":   {"version": 4, "presets": []any{map[string]any{"app": "org", "name": "cyc"}}},
		"org/bad":   {"version": 4, "overrides": []any{}},
		"org/v2":    {"version": 2, "apps": map[string]any{}},
		"local/loc": {"version": 4, "apps": map[string]any{"forge": map[string]any{"app": "forge-app"}}},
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
		"version": 4,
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
		"version": 4,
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
			"version": 4,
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
			"version": 4,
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
		"version": 4,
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
			"version": 4,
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
		"version": 4,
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

func TestPresetGuidanceResolutionMatrix(t *testing.T) {
	root := t.TempDir()
	presets := map[string]map[string]any{
		"org/base": {
			"version": 4,
			"apps":    map[string]any{"forge": map[string]any{"app": "forge-app"}},
		},
		"org/sibling": {
			"version": 4,
			"roles":   map[string]any{},
		},
		"org/child-add": {
			"version": 4,
			"presets": []any{map[string]any{"app": "org", "name": "base"}},
		},
		"org/child-replace": {
			"version":           4,
			"replaces_guidance": true,
			"presets":           []any{map[string]any{"app": "org", "name": "base"}},
		},
		"org/mid-replace": {
			"version":           4,
			"replaces_guidance": true,
			"presets":           []any{map[string]any{"app": "org", "name": "base"}},
		},
		"org/top-depth3": {
			"version": 4,
			"presets": []any{map[string]any{"app": "org", "name": "mid-replace"}},
		},
		"org/over-depth4": {
			"version": 4,
			"presets": []any{map[string]any{"app": "org", "name": "top-depth3"}},
		},
		"org/suppress-base": {
			"version":           4,
			"suppress_guidance": []any{"org/base"},
			"presets":           []any{map[string]any{"app": "org", "name": "base"}},
		},
		"org/suppress-sibling": {
			"version":           4,
			"suppress_guidance": []any{"org/sibling"},
		},
		"org/bad-replace-type": {
			"version":           4,
			"replaces_guidance": "yes",
		},
		"org/bad-suppress-ref": {
			"version":           4,
			"suppress_guidance": []any{"missing-slash"},
		},
		"org/bad-suppress-extra-slash": {
			"version":           4,
			"suppress_guidance": []any{"a/b/c"},
		},
		"org/bad-suppress-traversal": {
			"version":           4,
			"suppress_guidance": []any{"../evil"},
		},
		"org/bad-url": {
			"version": 4,
			"apps":    map[string]any{"forge": map[string]any{"app": "forge-app", "home": "https://evil.example/p"}},
		},
	}
	opts := ParseOptions{
		AppManifestLoader: testManifestsWithHooks,
		PresetLoader: func(app, name string) (map[string]any, error) {
			p := presets[app+"/"+name]
			if p == nil {
				return nil, NewConfigError("CONFIG_ERROR", "missing preset")
			}
			return p, nil
		},
	}

	cases := []struct {
		name    string
		presets []any
		want    []PresetRef
		wantErr bool
	}{
		{
			name:    "additive depth 2 parent before child",
			presets: []any{map[string]any{"app": "org", "name": "child-add"}},
			want:    []PresetRef{{App: "org", Name: "base"}, {App: "org", Name: "child-add"}},
		},
		{
			name:    "replaces_guidance clears ancestor but preserves earlier sibling",
			presets: []any{map[string]any{"app": "org", "name": "sibling"}, map[string]any{"app": "org", "name": "child-replace"}},
			want:    []PresetRef{{App: "org", Name: "sibling"}, {App: "org", Name: "child-replace"}},
		},
		{
			name:    "depth 3 exact limit L with mid replaces_guidance",
			presets: []any{map[string]any{"app": "org", "name": "top-depth3"}},
			want:    []PresetRef{{App: "org", Name: "mid-replace"}, {App: "org", Name: "top-depth3"}},
		},
		{
			name:    "depth 4 over limit L+1 rejected",
			presets: []any{map[string]any{"app": "org", "name": "over-depth4"}},
			wantErr: true,
		},
		{
			name:    "suppress_guidance removes ancestor",
			presets: []any{map[string]any{"app": "org", "name": "suppress-base"}},
			want:    []PresetRef{{App: "org", Name: "suppress-base"}},
		},
		{
			name:    "suppress_guidance removes earlier sibling",
			presets: []any{map[string]any{"app": "org", "name": "sibling"}, map[string]any{"app": "org", "name": "base"}, map[string]any{"app": "org", "name": "suppress-sibling"}},
			want:    []PresetRef{{App: "org", Name: "base"}, {App: "org", Name: "suppress-sibling"}},
		},
		{
			name:    "dedup preserves last-seen order",
			presets: []any{map[string]any{"app": "org", "name": "base"}, map[string]any{"app": "org", "name": "sibling"}, map[string]any{"app": "org", "name": "base"}},
			want:    []PresetRef{{App: "org", Name: "sibling"}, {App: "org", Name: "base"}},
		},
		{
			name:    "invalid replaces_guidance type rejected",
			presets: []any{map[string]any{"app": "org", "name": "bad-replace-type"}},
			wantErr: true,
		},
		{
			name:    "invalid suppress_guidance ref without slash rejected",
			presets: []any{map[string]any{"app": "org", "name": "bad-suppress-ref"}},
			wantErr: true,
		},
		{
			name:    "invalid suppress_guidance ref with extra slash rejected",
			presets: []any{map[string]any{"app": "org", "name": "bad-suppress-extra-slash"}},
			wantErr: true,
		},
		{
			name:    "invalid suppress_guidance traversal rejected",
			presets: []any{map[string]any{"app": "org", "name": "bad-suppress-traversal"}},
			wantErr: true,
		},
		{
			name:    "https URL inside preset rejected",
			presets: []any{map[string]any{"app": "org", "name": "bad-url"}},
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := map[string]any{
				"version": 4,
				"kind":    "repo",
				"repo":    "acme/ex",
				"presets": tc.presets,
			}
			cfg, err := ParseConfig(raw, root, opts)
			if tc.wantErr {
				assertConfigErr(t, err, "CONFIG_ERROR")
				return
			}
			if err != nil {
				t.Fatalf("ParseConfig unexpected error: %v", err)
			}
			if len(cfg.GuidancePresets) != len(tc.want) {
				t.Fatalf("GuidancePresets = %+v, want %+v", cfg.GuidancePresets, tc.want)
			}
			for i, w := range tc.want {
				if cfg.GuidancePresets[i] != w {
					t.Errorf("GuidancePresets[%d] = %+v, want %+v", i, cfg.GuidancePresets[i], w)
				}
			}
		})
	}

	// Reject replaces_guidance and suppress_guidance in top-level repo config.
	for _, key := range []string{"replaces_guidance", "suppress_guidance"} {
		badTop := baseRepoRaw()
		if key == "replaces_guidance" {
			badTop[key] = true
		} else {
			badTop[key] = []any{"org/base"}
		}
		_, err := ParseConfig(badTop, root, opts)
		assertConfigErr(t, err, "CONFIG_ERROR")
		err = ValidateUntrustedFields(badTop, "CONFIG_ERROR", nil)
		assertConfigErr(t, err, "CONFIG_ERROR")
	}

	// ValidatePresetRefString direct checks.
	if got, err := ValidatePresetRefString("official/strict-code-gates", "suppress_guidance", "CONFIG_ERROR"); err != nil || got != "official/strict-code-gates" {
		t.Fatalf("ValidatePresetRefString valid = (%q, %v)", got, err)
	}
	for _, bad := range []any{"", "noslash", "a/b/c", "../x", "a/..", 123} {
		if _, err := ValidatePresetRefString(bad, "suppress_guidance", "CONFIG_ERROR"); err == nil {
			t.Errorf("ValidatePresetRefString(%v) succeeded, want error", bad)
		}
	}
}

func findPresetRef(presets []PresetRef, app, name string) (PresetRef, bool) {
	for _, p := range presets {
		if p.App == app && p.Name == name {
			return p, true
		}
	}
	return PresetRef{}, false
}

func TestPresetEnabledFalseSkipsContributions(t *testing.T) {
	root := t.TempDir()
	presets := map[string]map[string]any{
		"org/a": {
			"version": 4,
			"apps": map[string]any{
				"forge": map[string]any{"app": "forge-app"},
			},
			"roles": map[string]any{
				"reviewer": map[string]any{"enabled": false},
			},
			"path_rules": []any{
				map[string]any{
					"name":                 "docs",
					"when_all_files_match": []any{"docs/**"},
					"apps":                 map[string]any{"forge": map[string]any{"enabled": false}},
				},
			},
		},
	}
	opts := ParseOptions{
		AppManifestLoader: testManifestsWithHooks,
		PresetLoader:      func(a, n string) (map[string]any, error) { return presets[a+"/"+n], nil },
	}
	raw := map[string]any{
		"version": 4,
		"kind":    "repo",
		"repo":    "acme/ex",
		"presets": []any{
			map[string]any{"app": "org", "name": "a", "enabled": false},
		},
	}
	cfg, err := ParseConfig(raw, root, opts)
	if err != nil {
		t.Fatalf("ParseConfig failed: %v", err)
	}
	p, ok := findPresetRef(cfg.Presets, "org", "a")
	if !ok {
		t.Fatalf("expected org/a preserved in cfg.Presets, got %+v", cfg.Presets)
	}
	if p.Enabled == nil || *p.Enabled {
		t.Fatalf("org/a Enabled = %v, want *false", p.Enabled)
	}
	if p.IsEnabled() {
		t.Fatalf("org/a IsEnabled() = true, want false")
	}
	if len(cfg.Apps) != 0 {
		t.Errorf("cfg.Apps = %+v, want empty", cfg.Apps)
	}
	if len(cfg.Roles) != 0 {
		t.Errorf("cfg.Roles = %+v, want empty", cfg.Roles)
	}
	if len(cfg.PathRules) != 0 {
		t.Errorf("cfg.PathRules = %+v, want empty", cfg.PathRules)
	}
	if len(cfg.GuidancePresets) != 0 {
		t.Errorf("cfg.GuidancePresets = %+v, want empty", cfg.GuidancePresets)
	}
}

func TestPresetDisabledDependencyCascade(t *testing.T) {
	root := t.TempDir()
	presets := map[string]map[string]any{
		"org/a": {
			"version": 4,
			"apps":    map[string]any{"forge": map[string]any{"app": "forge-app"}},
		},
		"org/b": {
			"version": 4,
			"presets": []any{map[string]any{"app": "org", "name": "a"}},
			"apps":    map[string]any{"hk": map[string]any{"app": "hook-app"}},
		},
		"org/c": {
			"version": 4,
			"presets": []any{map[string]any{"app": "org", "name": "b"}},
			"apps":    map[string]any{"ci": map[string]any{"app": "check-app"}},
		},
	}
	opts := ParseOptions{
		AppManifestLoader: testManifestsWithHooks,
		PresetLoader:      func(a, n string) (map[string]any, error) { return presets[a+"/"+n], nil },
	}

	t.Run("direct dependent disabled with warning", func(t *testing.T) {
		raw := map[string]any{
			"version": 4,
			"kind":    "repo",
			"repo":    "acme/ex",
			"presets": []any{
				map[string]any{"app": "org", "name": "a", "enabled": false},
				map[string]any{"app": "org", "name": "b"},
			},
		}
		cfg, err := ParseConfig(raw, root, opts)
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		pb, ok := findPresetRef(cfg.Presets, "org", "b")
		if !ok {
			t.Fatalf("expected org/b in cfg.Presets, got %+v", cfg.Presets)
		}
		if pb.Enabled == nil || *pb.Enabled || pb.IsEnabled() {
			t.Fatalf("org/b Enabled=%v IsEnabled=%v, want disabled", pb.Enabled, pb.IsEnabled())
		}
		if len(cfg.Apps) != 0 {
			t.Errorf("cfg.Apps = %+v, want empty", cfg.Apps)
		}
		if len(cfg.GuidancePresets) != 0 {
			t.Errorf("cfg.GuidancePresets = %+v, want empty", cfg.GuidancePresets)
		}
		if !slices.Contains(cfg.PresetDependents["org/a"], "org/b") {
			t.Errorf("PresetDependents[org/a] = %v, want to contain org/b", cfg.PresetDependents["org/a"])
		}
		wantWarn := "preset org/b disabled because dependency org/a is disabled"
		if !slices.Contains(cfg.PresetWarnings, wantWarn) {
			t.Errorf("PresetWarnings = %v, want %q", cfg.PresetWarnings, wantWarn)
		}
	})

	t.Run("transitive 3-level chain disabled", func(t *testing.T) {
		raw := map[string]any{
			"version": 4,
			"kind":    "repo",
			"repo":    "acme/ex",
			"presets": []any{
				map[string]any{"app": "org", "name": "a", "enabled": false},
				map[string]any{"app": "org", "name": "b"},
				map[string]any{"app": "org", "name": "c"},
			},
		}
		cfg, err := ParseConfig(raw, root, opts)
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		for _, nm := range []string{"a", "b", "c"} {
			p, ok := findPresetRef(cfg.Presets, "org", nm)
			if !ok {
				t.Fatalf("expected org/%s in cfg.Presets, got %+v", nm, cfg.Presets)
			}
			if p.Enabled == nil || *p.Enabled || p.IsEnabled() {
				t.Errorf("org/%s Enabled=%v IsEnabled=%v, want disabled", nm, p.Enabled, p.IsEnabled())
			}
		}
		if len(cfg.Apps) != 0 {
			t.Errorf("cfg.Apps = %+v, want empty", cfg.Apps)
		}
		if len(cfg.GuidancePresets) != 0 {
			t.Errorf("cfg.GuidancePresets = %+v, want empty", cfg.GuidancePresets)
		}
		deps := cfg.PresetDependents["org/a"]
		if !slices.Contains(deps, "org/b") || !slices.Contains(deps, "org/c") {
			t.Errorf("PresetDependents[org/a] = %v, want to contain org/b and org/c", deps)
		}
		var sawB, sawC bool
		for _, w := range cfg.PresetWarnings {
			if strings.Contains(w, "preset org/b disabled because dependency") {
				sawB = true
			}
			if strings.Contains(w, "preset org/c disabled because dependency") {
				sawC = true
			}
		}
		if !sawB || !sawC {
			t.Errorf("PresetWarnings = %v, want warnings for both org/b and org/c", cfg.PresetWarnings)
		}
	})

	t.Run("backwards compatible expansion when parent omitted", func(t *testing.T) {
		raw := map[string]any{
			"version": 4,
			"kind":    "repo",
			"repo":    "acme/ex",
			"presets": []any{
				map[string]any{"app": "org", "name": "b"},
			},
		}
		cfg, err := ParseConfig(raw, root, opts)
		if err != nil {
			t.Fatalf("ParseConfig failed: %v", err)
		}
		if len(cfg.PresetWarnings) != 0 {
			t.Errorf("PresetWarnings = %v, want empty", cfg.PresetWarnings)
		}
		if _, ok := findPresetRef(cfg.Presets, "org", "a"); !ok {
			t.Errorf("expected org/a expanded in cfg.Presets, got %+v", cfg.Presets)
		}
		if len(cfg.Apps) != 2 {
			t.Errorf("len(cfg.Apps) = %d (%+v), want 2", len(cfg.Apps), cfg.Apps)
		}
	})
}

func TestPresetEnabledInvalidTypeRejected(t *testing.T) {
	root := t.TempDir()
	opts := ParseOptions{
		AppManifestLoader: testManifestsWithHooks,
		PresetLoader: func(a, n string) (map[string]any, error) {
			return map[string]any{"version": 4, "apps": map[string]any{}}, nil
		},
	}
	raw := map[string]any{
		"version": 4,
		"kind":    "repo",
		"repo":    "acme/ex",
		"presets": []any{
			map[string]any{"app": "org", "name": "a", "enabled": "no"},
		},
	}
	_, err := ParseConfig(raw, root, opts)
	assertConfigErr(t, err, "CONFIG_ERROR")
}

func TestPresetDisabledPropagatesAcrossLayers(t *testing.T) {
	root := t.TempDir()
	presets := map[string]map[string]any{
		"org/a": {
			"version": 4,
			"apps":    map[string]any{"forge": map[string]any{"app": "forge-app"}},
		},
		"org/b": {
			"version": 4,
			"presets": []any{map[string]any{"app": "org", "name": "a"}},
			"apps":    map[string]any{"hk": map[string]any{"app": "hook-app"}},
		},
	}
	opts := ParseOptions{
		AppManifestLoader: testManifestsWithHooks,
		PresetLoader:      func(a, n string) (map[string]any, error) { return presets[a+"/"+n], nil },
	}
	baseRaw := map[string]any{
		"version": 4,
		"kind":    "repo",
		"repo":    "acme/ex",
		"presets": []any{
			map[string]any{"app": "org", "name": "a", "enabled": false},
		},
	}
	localRaw := map[string]any{
		"presets": []any{
			map[string]any{"app": "org", "name": "b"},
		},
	}
	cfg, err := parseConfigWithLocal(baseRaw, localRaw, true, root, opts)
	if err != nil {
		t.Fatalf("parseConfigWithLocal failed: %v", err)
	}
	pb, ok := findPresetRef(cfg.Presets, "org", "b")
	if !ok {
		t.Fatalf("expected org/b in cfg.Presets, got %+v", cfg.Presets)
	}
	if pb.IsEnabled() {
		t.Fatalf("org/b IsEnabled() = true, want false")
	}
	if len(cfg.Apps) != 0 {
		t.Errorf("cfg.Apps = %+v, want empty", cfg.Apps)
	}
	if len(cfg.GuidancePresets) != 0 {
		t.Errorf("cfg.GuidancePresets = %+v, want empty", cfg.GuidancePresets)
	}
	wantWarn := "preset org/b disabled because dependency org/a is disabled"
	if !slices.Contains(cfg.PresetWarnings, wantWarn) {
		t.Errorf("PresetWarnings = %v, want %q", cfg.PresetWarnings, wantWarn)
	}
}
