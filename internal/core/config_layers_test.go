package core

import (
	"testing"
)

func TestNormalizeDeltaAndMergePathRules(t *testing.T) {
	nd, err := normalizeDelta(map[string]any{
		"app":        "check-app",
		"enabled":    true,
		"require_ci": false,
		"flat_key":   "v1",
		"options":    map[string]any{"require_ci": true, "nested": 2},
	}, AppReservedKeys, true)
	if err != nil {
		t.Fatalf("normalizeDelta valid failed: %v", err)
	}
	opts, ok := nd["options"].(map[string]any)
	if !ok || opts["require_ci"] != true || opts["flat_key"] != "v1" || opts["nested"] != 2 {
		t.Errorf("explicit options precedence failed: %v", nd["options"])
	}
	if _, err := normalizeDelta(map[string]any{"enabled": "yes"}, AppReservedKeys, true); err == nil {
		t.Errorf("expected error for non-bool enabled")
	}

	baseRules := []any{
		map[string]any{
			"name":                 "docs",
			"when_all_files_match": []any{"docs/**"},
			"apps":                 map[string]any{"ci": map[string]any{"enabled": false}},
		},
		map[string]any{
			"name":                 "temp",
			"when_all_files_match": []any{"tmp/**"},
			"apps":                 map[string]any{"ci": map[string]any{"enabled": false}},
		},
	}
	overRules := []any{
		map[string]any{
			"name": "docs",
			"apps": map[string]any{"lint": map[string]any{"enabled": false}},
		},
		map[string]any{"name": "temp", "enabled": false},
		map[string]any{
			"name":                 "tests",
			"when_all_files_match": []any{"tests/**"},
			"roles":                map[string]any{"reviewer": map[string]any{"enabled": true}},
		},
	}
	merged, err := mergePathRules(baseRules, overRules)
	if err != nil {
		t.Fatalf("mergePathRules failed: %v", err)
	}
	if len(merged) != 2 {
		t.Fatalf("len(merged) = %d, want 2 (temp removed)", len(merged))
	}
	docsRule := merged[0].(map[string]any)
	apps := docsRule["apps"].(map[string]any)
	if apps["ci"] == nil || apps["lint"] == nil {
		t.Errorf("expected deep-merged apps in docs rule: %v", apps)
	}
	if merged[1].(map[string]any)["name"] != "tests" {
		t.Errorf("second rule name = %v, want tests", merged[1].(map[string]any)["name"])
	}
}

func TestMergeHooksAndParseHooks(t *testing.T) {
	base := []any{
		map[string]any{
			"id":      "h1",
			"stage":   "open_pr",
			"when":    "before",
			"mode":    "sync",
			"action":  "check",
			"options": map[string]any{"strict": true},
		},
	}
	over := []any{
		map[string]any{
			"id":      "h1",
			"options": map[string]any{"extra": 1},
		},
	}
	merged, err := mergeHooks(base, over, true)
	if err != nil {
		t.Fatalf("mergeHooks valid failed: %v", err)
	}
	specs, err := parseHooks(merged, "check-app")
	if err != nil {
		t.Fatalf("parseHooks valid failed: %v", err)
	}
	if len(specs) != 1 || specs[0].App != "check-app" || specs[0].TimeoutSec != 30 || !specs[0].Enabled {
		t.Fatalf("unexpected HookSpec: %+v", specs)
	}
	if specs[0].Options["strict"] != true || specs[0].Options["extra"] != 1 {
		t.Errorf("merged hook options mismatch: %v", specs[0].Options)
	}

	// Duplicate hook id in same layer rejected.
	_, err = mergeHooks(nil, []any{
		map[string]any{"id": "dup", "stage": "merge", "when": "after", "mode": "async", "action": "run"},
		map[string]any{"id": "dup", "stage": "merge", "when": "after", "mode": "async", "action": "run"},
	}, false)
	assertConfigErr(t, err, "CONFIG_ERROR")

	// Preset hook without id rejected.
	_, err = mergeHooks(nil, []any{
		map[string]any{"stage": "merge", "when": "after", "mode": "async", "action": "run"},
	}, true)
	assertConfigErr(t, err, "CONFIG_ERROR")

	// Live hook stages accepted, unknown stage rejected.
	for _, st := range HookStages {
		_, err := parseHooks([]any{
			map[string]any{"stage": st, "when": "before", "mode": "sync", "app": "a", "action": "run"},
		}, "")
		if err != nil {
			t.Errorf("live stage %q unexpectedly failed: %v", st, err)
		}
	}
	_, err = parseHooks([]any{
		map[string]any{"stage": "post_commit", "when": "before", "mode": "sync", "app": "a", "action": "run"},
	}, "")
	assertConfigErr(t, err, "CONFIG_ERROR")
}

func TestValidateManifest(t *testing.T) {
	raw := map[string]any{
		"provides":              []any{"reviewer", "hooks"},
		"singleton":             false,
		"priority":              25,
		"run_last":              true,
		"evaluates_on_findings": true,
		"default_hooks": []any{
			map[string]any{"id": "d1", "stage": "gate_evaluate", "when": "after", "mode": "sync", "action": "audit"},
		},
		"option_weakening": map[string]any{
			"max_lines": "increase",
			"tier":      map[string]any{"mode": "rank", "order": []any{"strict", "relaxed"}},
		},
	}
	mf, err := validateManifest("check-app", raw)
	if err != nil {
		t.Fatalf("validateManifest valid failed: %v", err)
	}
	if mf.priority != 25 || !mf.runLast || !mf.evalOnFindings || len(mf.provides) != 2 {
		t.Errorf("unexpected manifest: %+v", mf)
	}
	if len(mf.defaultHooks) != 1 || mf.defaultHooks[0].(map[string]any)["app"] != "check-app" {
		t.Errorf("default_hooks app injection failed: %+v", mf.defaultHooks)
	}

	// Reject harness role, unknown weakening mode, invalid rank, nil manifest.
	badManifests := []map[string]any{
		nil,
		{"provides": []any{"harness"}},
		{"provides": []any{"unknown_role"}},
		{"priority": "fast"},
		{"option_weakening": map[string]any{"k": "bogus_mode"}},
		{"option_weakening": map[string]any{"k": map[string]any{"mode": "rank", "order": []any{}}}},
	}
	for i, bad := range badManifests {
		if _, err := validateManifest("app", bad); err == nil {
			t.Errorf("badManifests[%d] unexpectedly succeeded", i)
		}
	}
}

func TestExpandPresetsDepthCyclesAndForbiddenKeys(t *testing.T) {
	chain := map[string]map[string]any{
		"org/p1":    {"version": 3, "presets": []any{map[string]any{"app": "org", "name": "p2"}}},
		"org/p2":    {"version": 3, "presets": []any{map[string]any{"app": "org", "name": "p3"}}},
		"org/p3":    {"version": 3, "apps": map[string]any{"forge": map[string]any{"app": "forge-app"}}},
		"org/p4":    {"version": 3, "presets": []any{map[string]any{"app": "org", "name": "p1"}}},
		"org/cyc":   {"version": 3, "presets": []any{map[string]any{"app": "org", "name": "cyc"}}},
		"org/bad":   {"version": 3, "overrides": []any{}},
		"org/v2":    {"version": 2, "apps": map[string]any{}},
		"local/loc": {"version": 3, "pr_gate_required": true},
	}
	ldr := func(app, name string) (map[string]any, error) {
		p := chain[app+"/"+name]
		if p == nil {
			return nil, NewConfigError("CONFIG_ERROR", "missing preset")
		}
		return p, nil
	}

	layers, refs, err := expandPresets([]any{map[string]any{"app": "org", "name": "p1"}}, ldr, 1, nil)
	if err != nil {
		t.Fatalf("expandPresets chain failed: %v", err)
	}
	if len(layers) != 3 || len(refs) != 3 {
		t.Fatalf("got %d layers / %d refs, want 3", len(layers), len(refs))
	}
	if refs[0].Name != "p3" || refs[1].Name != "p2" || refs[2].Name != "p1" {
		t.Errorf("preset expansion order = %+v, want [p3 p2 p1]", refs)
	}

	// Default app is "local" when omitted.
	_, locRefs, err := expandPresets([]any{map[string]any{"name": "loc"}}, ldr, 1, nil)
	if err != nil || len(locRefs) != 1 || locRefs[0].App != "local" {
		t.Fatalf("local preset failed: refs=%+v err=%v", locRefs, err)
	}

	// Missing loader fails closed.
	_, _, err = expandPresets([]any{map[string]any{"app": "org", "name": "p3"}}, nil, 1, nil)
	assertConfigErr(t, err, "CONFIG_ERROR")

	for _, bad := range []string{"p4", "cyc", "bad", "v2"} {
		_, _, err := expandPresets([]any{map[string]any{"app": "org", "name": bad}}, ldr, 1, nil)
		assertConfigErr(t, err, "CONFIG_ERROR")
	}
}

func TestCheckCardinality(t *testing.T) {
	validRepo := []AppBinding{
		{ID: "ws", App: "ws-app", Enabled: true, Provides: []string{"workspace"}, Singleton: true},
		{ID: "fg", App: "forge-app", Enabled: true, Provides: []string{"forge"}, Singleton: true},
	}
	if err := checkCardinality(ProjectKindRepo, validRepo); err != nil {
		t.Fatalf("validRepo failed: %v", err)
	}
	// Workspace kind allows 0 forge bindings.
	if err := checkCardinality(ProjectKindWorkspace, validRepo[:1]); err != nil {
		t.Fatalf("workspace without forge failed: %v", err)
	}
	// Repo kind requires exactly 1 forge.
	assertConfigErr(t, checkCardinality(ProjectKindRepo, validRepo[:1]), "CONFIG_ERROR")
	// Duplicate workspace fails.
	dupWS := append(append([]AppBinding(nil), validRepo...), AppBinding{ID: "ws2", App: "ws2-app", Enabled: true, Provides: []string{"workspace"}})
	assertConfigErr(t, checkCardinality(ProjectKindRepo, dupWS), "CONFIG_ERROR")
	// Duplicate singleton app fails.
	dupSingle := append(append([]AppBinding(nil), validRepo...), AppBinding{ID: "s1", App: "single-app", Enabled: true, Singleton: true}, AppBinding{ID: "s2", App: "single-app", Enabled: true, Singleton: true})
	assertConfigErr(t, checkCardinality(ProjectKindRepo, dupSingle), "CONFIG_ERROR")
}
