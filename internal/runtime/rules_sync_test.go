package runtime

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func installTestApp(t *testing.T, homeDir, name string, provides []string, agentsMD, skillMD string) {
	t.Helper()
	appDir := filepath.Join(homeDir, "apps", name)
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatalf("mkdir app %s: %v", name, err)
	}
	files := map[string]any{}
	writeAndHash := func(rel, content string) {
		fp := filepath.Join(appDir, rel)
		if err := os.WriteFile(fp, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", fp, err)
		}
		h, err := SHA256File(fp)
		if err != nil {
			t.Fatalf("hash %s: %v", fp, err)
		}
		files[rel] = h
	}
	writeAndHash("run.sh", "#!/bin/sh\necho ok\n")
	if agentsMD != "" {
		writeAndHash("AGENTS.md", agentsMD)
	}
	if skillMD != "" {
		writeAndHash("SKILL.md", skillMD)
	}
	mf := map[string]any{
		"name": name, "api_version": 1, "version": "1.0.0",
		"provides": provides, "entry": []string{"run.sh"},
	}
	mfBytes, err := json.Marshal(mf)
	if err != nil {
		t.Fatalf("marshal app.json: %v", err)
	}
	writeAndHash("app.json", string(mfBytes))

	_, err = UpdateAppsLock(homeDir, func(lock map[string]any) error {
		apps, _ := lock["apps"].(map[string]any)
		if apps == nil {
			apps = map[string]any{}
			lock["apps"] = apps
		}
		apps[name] = map[string]any{
			"version": "1.0.0", "source": "official", "source_url": "", "platform": "any",
			"installed_at": "2026-12-16T00:00:00Z", "api_version": 1, "kind": "script",
			"entrypoint": "run.sh", "files": files,
		}
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateAppsLock(%s): %v", name, err)
	}
}

func writeTestProjectConfig(t *testing.T, projRoot, repo string, apps map[string]any) {
	t.Helper()
	dgDir := filepath.Join(projRoot, ".delivery-gate")
	if err := os.MkdirAll(dgDir, 0o755); err != nil {
		t.Fatalf("mkdir .delivery-gate: %v", err)
	}
	raw, err := json.Marshal(map[string]any{
		"version": 3, "repo": repo, "default_branch": "main", "apps": apps,
	})
	if err != nil {
		t.Fatalf("marshal project config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dgDir, "config.json"), raw, 0o600); err != nil {
		t.Fatalf("write config.json: %v", err)
	}
}

func TestHomeConfigAndKnownProjects(t *testing.T) {
	homeDir := t.TempDir()
	stateDir := filepath.Join(homeDir, "state")

	hc, err := LoadHomeConfig(homeDir)
	if err != nil || hc.RulesDir != "" || len(hc.Harnesses) != 0 {
		t.Fatalf("LoadHomeConfig(missing) = (%+v, %v)", hc, err)
	}

	rulesDir := filepath.Join(homeDir, "rules")
	cfgBytes, _ := json.Marshal(map[string]any{
		"rules_dir": rulesDir,
		"harnesses": []string{"my-harness", "my-harness"},
	})
	if err := os.WriteFile(filepath.Join(homeDir, "config.json"), cfgBytes, 0o600); err != nil {
		t.Fatalf("write home config: %v", err)
	}
	hc, err = LoadHomeConfig(homeDir)
	if err != nil || hc.RulesDir != filepath.Clean(rulesDir) || len(hc.Harnesses) != 1 || hc.Harnesses[0] != "my-harness" {
		t.Fatalf("LoadHomeConfig = (%+v, %v)", hc, err)
	}
	rd, err := ResolveRulesDir(homeDir)
	if err != nil || rd != filepath.Clean(rulesDir) {
		t.Fatalf("ResolveRulesDir = (%q, %v)", rd, err)
	}

	proj := t.TempDir()
	slug := ProjectSlug(proj, "owner/repo")
	if !strings.HasPrefix(slug, "owner__repo--") || len(slug) != len("owner__repo--")+8 {
		t.Errorf("unexpected ProjectSlug: %q", slug)
	}
	if _, err := RecordKnownProject(stateDir, proj, "owner/repo"); err != nil {
		t.Fatalf("RecordKnownProject: %v", err)
	}
	known, err := LoadKnownProjects(stateDir)
	if err != nil || len(known) != 1 || known[0].Repo != "owner/repo" || known[0].ProjectSlug != slug {
		t.Fatalf("LoadKnownProjects = (%+v, %v)", known, err)
	}
}

func TestSyncProjectRulesFallbackPruneAndTamperGuard(t *testing.T) {
	homeDir := t.TempDir()
	stateDir := filepath.Join(homeDir, "state")
	projRoot := t.TempDir()
	rulesDir := filepath.Join(projRoot, ".managed-rules")
	env := &RuntimeEnv{HomeDir: homeDir, StateDir: stateDir, AppsDir: filepath.Join(homeDir, "apps"), PresetsDir: filepath.Join(homeDir, "presets")}

	skipRes, err := SyncProjectRules(context.Background(), projRoot, SyncRulesOptions{Env: env})
	if err != nil || !skipRes.Skipped || skipRes.Reason != "no_project_config" {
		t.Fatalf("SyncProjectRules(unconfigured) = (%+v, %v)", skipRes, err)
	}

	hcBytes, _ := json.Marshal(map[string]any{"rules_dir": rulesDir})
	if err := os.WriteFile(filepath.Join(homeDir, "config.json"), hcBytes, 0o600); err != nil {
		t.Fatalf("write home config: %v", err)
	}
	installTestApp(t, homeDir, "fg-app", []string{"forge"}, "# Forge Rules", "# Forge Skill")
	writeTestProjectConfig(t, projRoot, "owner/repo", map[string]any{
		"fg": map[string]any{"app": "fg-app", "enabled": true},
	})

	slug := ProjectSlug(projRoot, "owner/repo")
	slugDir := filepath.Join(rulesDir, slug)
	if err := os.MkdirAll(slugDir, 0o755); err != nil {
		t.Fatalf("mkdir slugDir: %v", err)
	}
	staleFile := filepath.Join(slugDir, "dg-old-app.md")
	if err := os.WriteFile(staleFile, []byte(ManagedMarker("old-app")+"\nold\n"), 0o600); err != nil {
		t.Fatalf("write stale file: %v", err)
	}
	userFile := filepath.Join(slugDir, "dg-custom.md")
	if err := os.WriteFile(userFile, []byte("# User Authored\n"), 0o600); err != nil {
		t.Fatalf("write user file: %v", err)
	}

	res, err := SyncProjectRules(context.Background(), projRoot, SyncRulesOptions{Env: env})
	if err != nil || !res.OK || res.Skipped {
		t.Fatalf("SyncProjectRules = (%+v, %v)", res, err)
	}
	if len(res.Written) != 1 || len(res.Pruned) != 1 {
		t.Fatalf("expected 1 written and 1 pruned, got written=%v pruned=%v", res.Written, res.Pruned)
	}
	if pathExists(staleFile) {
		t.Errorf("stale managed file was not pruned: %s", staleFile)
	}
	if !pathExists(userFile) {
		t.Errorf("user-authored file was wrongly pruned: %s", userFile)
	}
	content, err := os.ReadFile(res.Written[0])
	if err != nil || !strings.Contains(string(content), ManagedMarker("fg-app")) || !strings.Contains(string(content), "# Forge Skill") {
		t.Errorf("unexpected managed rule content: (%q, %v)", string(content), err)
	}

	// Refuses to overwrite an unmanaged file matching an active app name.
	if err := os.WriteFile(res.Written[0], []byte("# Hand edited without marker\n"), 0o600); err != nil {
		t.Fatalf("overwrite without marker: %v", err)
	}
	_, err = SyncProjectRules(context.Background(), projRoot, SyncRulesOptions{Env: env})
	var te *TrustError
	if !errors.As(err, &te) || te.Code != "TAMPER_DETECTED" {
		t.Fatalf("expected TAMPER_DETECTED on unmanaged file overwrite, got %v", err)
	}
}

func TestSyncProjectRulesHarnessCallback(t *testing.T) {
	homeDir := t.TempDir()
	stateDir := filepath.Join(homeDir, "state")
	projRoot := t.TempDir()
	env := &RuntimeEnv{HomeDir: homeDir, StateDir: stateDir, AppsDir: filepath.Join(homeDir, "apps"), PresetsDir: filepath.Join(homeDir, "presets")}

	installTestApp(t, homeDir, "fg-app", []string{"forge"}, "# Forge", "")
	installTestApp(t, homeDir, "my-harness", []string{"harness"}, "", "")
	writeTestProjectConfig(t, projRoot, "owner/repo", map[string]any{
		"fg": map[string]any{"app": "fg-app", "enabled": true},
	})

	harnessCalled := false
	harnessFn := func(_ context.Context, name string, req HarnessSyncRequest) (map[string]any, error) {
		harnessCalled = true
		if name != "my-harness" || len(req.Rules) != 1 || req.Rules[0].App != "fg-app" {
			t.Errorf("unexpected harness call: name=%s req=%+v", name, req)
		}
		return map[string]any{
			"written": []string{".agents/rules/dg-fg-app.md"},
			"pruned":  []string{".agents/rules/dg-old.md"},
		}, nil
	}

	res, err := SyncProjectRules(context.Background(), projRoot, SyncRulesOptions{
		Env: env, HarnessSync: harnessFn,
	})
	if err != nil || !harnessCalled || len(res.Harnesses) != 1 || len(res.Written) != 1 || len(res.Pruned) != 1 {
		t.Fatalf("harness sync = (%+v, called=%v, err=%v)", res, harnessCalled, err)
	}
}

func TestSyncProjectRulesExplicitEmptyHarnessesUsesFallback(t *testing.T) {
	homeDir := t.TempDir()
	stateDir := filepath.Join(homeDir, "state")
	projRoot := t.TempDir()
	rulesDir := filepath.Join(homeDir, "rules")
	env := &RuntimeEnv{HomeDir: homeDir, StateDir: stateDir, AppsDir: filepath.Join(homeDir, "apps"), PresetsDir: filepath.Join(homeDir, "presets")}

	hcBytes, _ := json.Marshal(map[string]any{"rules_dir": rulesDir, "harnesses": []string{}})
	if err := os.WriteFile(filepath.Join(homeDir, "config.json"), hcBytes, 0o600); err != nil {
		t.Fatalf("write home config: %v", err)
	}
	installTestApp(t, homeDir, "fg-app", []string{"forge"}, "# Forge Rules", "")
	installTestApp(t, homeDir, "my-harness", []string{"harness"}, "", "")
	writeTestProjectConfig(t, projRoot, "owner/repo", map[string]any{
		"fg": map[string]any{"app": "fg-app", "enabled": true},
	})

	harnessCalled := false
	res, err := SyncProjectRules(context.Background(), projRoot, SyncRulesOptions{
		Env: env,
		HarnessSync: func(_ context.Context, _ string, _ HarnessSyncRequest) (map[string]any, error) {
			harnessCalled = true
			return map[string]any{}, nil
		},
	})
	if err != nil {
		t.Fatalf("SyncProjectRules: %v", err)
	}
	if harnessCalled || len(res.Harnesses) != 0 {
		t.Fatalf("expected harness disabled, got called=%v harnesses=%v", harnessCalled, res.Harnesses)
	}
	if len(res.Written) != 1 || !strings.HasPrefix(res.Written[0], rulesDir) {
		t.Fatalf("expected rule written to fallback rules_dir %q, got %v", rulesDir, res.Written)
	}
}

func installTestDirPreset(t *testing.T, homeDir, provider, name string, presetObj map[string]any, agentsMD string) {
	t.Helper()
	presetDir := filepath.Join(homeDir, "presets", provider, name)
	_ = ClearReadonlyTree(presetDir)
	_ = os.RemoveAll(presetDir)
	if err := os.MkdirAll(presetDir, 0o755); err != nil {
		t.Fatalf("mkdir preset %s/%s: %v", provider, name, err)
	}
	raw, err := json.Marshal(presetObj)
	if err != nil {
		t.Fatalf("marshal preset: %v", err)
	}
	pPath := filepath.Join(presetDir, "preset.json")
	if err := os.WriteFile(pPath, raw, 0o600); err != nil {
		t.Fatalf("write preset.json: %v", err)
	}
	pSHA, err := SHA256File(pPath)
	if err != nil {
		t.Fatalf("sha preset.json: %v", err)
	}
	files := map[string]any{"preset.json": pSHA}
	if agentsMD != "" {
		aPath := filepath.Join(presetDir, "AGENTS.md")
		if err := os.WriteFile(aPath, []byte(agentsMD), 0o600); err != nil {
			t.Fatalf("write AGENTS.md: %v", err)
		}
		aSHA, err := SHA256File(aPath)
		if err != nil {
			t.Fatalf("sha AGENTS.md: %v", err)
		}
		files["AGENTS.md"] = aSHA
	}
	_, err = UpdateAppsLock(homeDir, func(lock map[string]any) error {
		presets, _ := lock["presets"].(map[string]any)
		if presets == nil {
			presets = map[string]any{}
			lock["presets"] = presets
		}
		presets[provider+"/"+name] = map[string]any{
			"version":      "1.0.0",
			"source":       provider,
			"path":         "presets/" + provider + "/" + name + "/preset.json",
			"sha256":       pSHA,
			"files":        files,
			"installed_at": "2026-12-19T00:00:00Z",
		}
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateAppsLock preset %s/%s: %v", provider, name, err)
	}
}

func TestSyncProjectRulesPresetGuidanceWireSeamAndFallback(t *testing.T) {
	homeDir := t.TempDir()
	stateDir := filepath.Join(homeDir, "state")
	projRoot := t.TempDir()
	rulesDir := filepath.Join(projRoot, ".managed-rules")
	env := &RuntimeEnv{HomeDir: homeDir, StateDir: stateDir, AppsDir: filepath.Join(homeDir, "apps"), PresetsDir: filepath.Join(homeDir, "presets")}
	t.Cleanup(func() { _ = ClearReadonlyTree(homeDir) })

	installTestApp(t, homeDir, "fg-app", []string{"forge"}, "# Forge Rules\n", "")
	installTestDirPreset(t, homeDir, "official", "base", map[string]any{
		"version": 3,
		"apps":    map[string]any{"fg": map[string]any{"app": "fg-app", "enabled": true}},
	}, "# Base Preset Guidance\n")
	installTestDirPreset(t, homeDir, "official", "strict", map[string]any{
		"version":           3,
		"replaces_guidance": true,
		"presets":           []any{map[string]any{"app": "official", "name": "base"}},
	}, "# Strict Preset Guidance\n")

	dgDir := filepath.Join(projRoot, ".delivery-gate")
	if err := os.MkdirAll(dgDir, 0o755); err != nil {
		t.Fatalf("mkdir .delivery-gate: %v", err)
	}
	cfgBytes, _ := json.Marshal(map[string]any{
		"version":        3,
		"repo":           "owner/repo",
		"default_branch": "main",
		"presets":        []any{map[string]any{"app": "official", "name": "strict"}},
	})
	if err := os.WriteFile(filepath.Join(dgDir, "config.json"), cfgBytes, 0o600); err != nil {
		t.Fatalf("write config.json: %v", err)
	}

	// 1. Strict wire-frame contract check (DisallowUnknownFields) on harness.sync_rules params.
	hcBytes, _ := json.Marshal(map[string]any{"rules_dir": rulesDir})
	if err := os.WriteFile(filepath.Join(homeDir, "config.json"), hcBytes, 0o600); err != nil {
		t.Fatalf("write home config: %v", err)
	}
	installTestApp(t, homeDir, "my-harness", []string{"harness"}, "", "")
	var capturedReq HarnessSyncRequest
	resH, err := SyncProjectRules(context.Background(), projRoot, SyncRulesOptions{
		Env: env,
		HarnessSync: func(_ context.Context, name string, req HarnessSyncRequest) (map[string]any, error) {
			capturedReq = req
			return map[string]any{"ok": true, "written": []string{".agents/rules/dg-preset-official--strict.md"}}, nil
		},
	})
	if err != nil || !resH.OK {
		t.Fatalf("SyncProjectRules harness = (%+v, %v)", resH, err)
	}
	if len(capturedReq.Presets) != 1 || capturedReq.Presets[0].Preset != "official/strict" || capturedReq.Presets[0].AgentsMD != "# Strict Preset Guidance\n" {
		t.Fatalf("capturedReq.Presets = %+v, want only official/strict (base replaced)", capturedReq.Presets)
	}

	wireBytes, err := json.Marshal(buildHarnessSyncParams(capturedReq))
	if err != nil {
		t.Fatalf("marshal wire params: %v", err)
	}
	type strictWireSyncParams struct {
		Scope           string          `json:"scope"`
		ProjectRoot     string          `json:"project_root"`
		Repo            string          `json:"repo"`
		DefaultBranch   string          `json:"default_branch"`
		DeliveryGateBin string          `json:"delivery_gate_bin"`
		OSName          string          `json:"os_name"`
		ActiveApps      []string        `json:"active_apps"`
		Apps            []RuleDoc       `json:"apps"`
		Presets         []PresetRuleDoc `json:"presets"`
	}
	dec := json.NewDecoder(strings.NewReader(string(wireBytes)))
	dec.DisallowUnknownFields()
	var decoded strictWireSyncParams
	if err := dec.Decode(&decoded); err != nil {
		t.Fatalf("strict wire decode failed: %v (raw=%s)", err, string(wireBytes))
	}
	if decoded.Scope != "project" || decoded.Repo != "owner/repo" || len(decoded.Apps) != 1 || len(decoded.Presets) != 1 {
		t.Fatalf("unexpected decoded wire params: %+v", decoded)
	}
	if decoded.Presets[0].Provider != "official" || decoded.Presets[0].Name != "strict" {
		t.Fatalf("unexpected decoded preset: %+v", decoded.Presets[0])
	}

	// 2. Multi-tick lifecycle on rules_dir fallback (disable harnesses via empty list).
	hcFallback, _ := json.Marshal(map[string]any{"rules_dir": rulesDir, "harnesses": []string{}})
	if err := os.WriteFile(filepath.Join(homeDir, "config.json"), hcFallback, 0o600); err != nil {
		t.Fatalf("write fallback home config: %v", err)
	}
	slug := ProjectSlug(projRoot, "owner/repo")
	slugDir := filepath.Join(rulesDir, slug)
	if err := os.MkdirAll(slugDir, 0o755); err != nil {
		t.Fatalf("mkdir slugDir: %v", err)
	}
	userPresetFile := filepath.Join(slugDir, "dg-preset-custom.md")
	if err := os.WriteFile(userPresetFile, []byte("# User Authored Preset Note\n"), 0o600); err != nil {
		t.Fatalf("write userPresetFile: %v", err)
	}

	// Tick 1: writes both app rule and preset rule.
	res1, err := SyncProjectRules(context.Background(), projRoot, SyncRulesOptions{Env: env})
	if err != nil || len(res1.Written) != 2 {
		t.Fatalf("Tick 1 fallback sync = (%+v, %v)", res1, err)
	}
	presetRulePath := filepath.Join(slugDir, "dg-preset-official--strict.md")
	pContent, err := os.ReadFile(presetRulePath)
	if err != nil || !strings.Contains(string(pContent), PresetManagedMarker("official/strict")) || !strings.Contains(string(pContent), "# Strict Preset Guidance") {
		t.Fatalf("preset rule content = (%q, %v)", string(pContent), err)
	}

	// Tick 2: update preset removing AGENTS.md -> prunes managed preset rule, keeps user file.
	installTestDirPreset(t, homeDir, "official", "strict", map[string]any{
		"version":           3,
		"replaces_guidance": true,
		"presets":           []any{map[string]any{"app": "official", "name": "base"}},
	}, "")
	res2, err := SyncProjectRules(context.Background(), projRoot, SyncRulesOptions{Env: env})
	if err != nil || len(res2.Pruned) != 1 || res2.Pruned[0] != presetRulePath {
		t.Fatalf("Tick 2 fallback sync = (%+v, %v)", res2, err)
	}
	if pathExists(presetRulePath) {
		t.Fatalf("stale preset rule was not pruned: %s", presetRulePath)
	}
	if !pathExists(userPresetFile) {
		t.Fatalf("user-authored preset file was wrongly pruned")
	}

	// Tick 3: re-add AGENTS.md, then tamper 1 byte -> TAMPER_DETECTED and no writes.
	installTestDirPreset(t, homeDir, "official", "strict", map[string]any{
		"version":           3,
		"replaces_guidance": true,
		"presets":           []any{map[string]any{"app": "official", "name": "base"}},
	}, "# Strict Preset Guidance\n")
	tamperedAgents := filepath.Join(homeDir, "presets", "official", "strict", "AGENTS.md")
	if err := os.WriteFile(tamperedAgents, []byte("# Strict Preset GuidancE\n"), 0o600); err != nil {
		t.Fatalf("tamper preset AGENTS.md: %v", err)
	}
	_, tamperErr := SyncProjectRules(context.Background(), projRoot, SyncRulesOptions{Env: env})
	var te *TrustError
	if !errors.As(tamperErr, &te) || te.Code != "TAMPER_DETECTED" {
		t.Fatalf("expected TAMPER_DETECTED on tampered preset AGENTS.md, got %v", tamperErr)
	}
	if pathExists(presetRulePath) {
		t.Fatalf("preset rule should not be written when tamper is detected")
	}
}

func TestDefaultAppHostHarnessSyncInvokedWhenNil(t *testing.T) {
	homeDir := t.TempDir()
	stateDir := filepath.Join(homeDir, "state")
	projRoot := t.TempDir()
	env := &RuntimeEnv{HomeDir: homeDir, StateDir: stateDir, AppsDir: filepath.Join(homeDir, "apps"), PresetsDir: filepath.Join(homeDir, "presets")}
	t.Cleanup(func() { _ = ClearReadonlyTree(homeDir) })

	installTestApp(t, homeDir, "fg-app", []string{"forge"}, "# Forge\n", "")
	installTestDirPreset(t, homeDir, "official", "strict", map[string]any{
		"version": 3,
		"apps":    map[string]any{"fg": map[string]any{"app": "fg-app", "enabled": true}},
	}, "# Strict Guidance\n")

	// Install a minimal Python api_version: 1 stdio harness that echoes received presets in written.
	hDir := filepath.Join(homeDir, "apps", "stdio-harness")
	if err := os.MkdirAll(hDir, 0o755); err != nil {
		t.Fatalf("mkdir stdio-harness: %v", err)
	}
	pyScript := `import json, sys
for line in sys.stdin:
    req = json.loads(line)
    rid = req.get("id")
    m = req.get("method")
    if m == "initialize":
        resp = {"api_version": 1, "id": rid, "ok": True, "result": {"name": "stdio-harness"}}
    elif m == "harness.sync_rules":
        p = req.get("params", {})
        written = [f".agents/rules/dg-preset-{x['provider']}--{x['name']}.md" for x in p.get("presets", [])]
        resp = {"api_version": 1, "id": rid, "ok": True, "result": {"ok": True, "written": written, "pruned": []}}
    elif m == "shutdown":
        resp = {"api_version": 1, "id": rid, "ok": True, "result": {"ok": True}}
        sys.stdout.write(json.dumps(resp) + "\n")
        sys.stdout.flush()
        break
    else:
        resp = {"api_version": 1, "id": rid, "ok": False, "error": {"code": "UNKNOWN", "message": m}}
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
`
	epPath := filepath.Join(hDir, "main.py")
	if err := os.WriteFile(epPath, []byte(pyScript), 0o700); err != nil {
		t.Fatalf("write main.py: %v", err)
	}
	epSHA, _ := SHA256File(epPath)
	mfBytes, _ := json.Marshal(map[string]any{
		"name": "stdio-harness", "api_version": 1, "version": "1.0.0",
		"provides": []string{"harness"}, "command": []string{"python3", "main.py"},
	})
	mfPath := filepath.Join(hDir, "app.json")
	if err := os.WriteFile(mfPath, mfBytes, 0o600); err != nil {
		t.Fatalf("write app.json: %v", err)
	}
	mfSHA, _ := SHA256File(mfPath)
	if _, err := UpdateAppsLock(homeDir, func(lock map[string]any) error {
		lock["apps"].(map[string]any)["stdio-harness"] = map[string]any{
			"version": "1.0.0", "source": "official", "api_version": 1, "kind": "script",
			"entrypoint": "main.py", "files": map[string]any{"main.py": epSHA, "app.json": mfSHA},
		}
		return nil
	}); err != nil {
		t.Fatalf("lock stdio-harness: %v", err)
	}

	dgDir := filepath.Join(projRoot, ".delivery-gate")
	if err := os.MkdirAll(dgDir, 0o755); err != nil {
		t.Fatalf("mkdir .delivery-gate: %v", err)
	}
	cfgBytes, _ := json.Marshal(map[string]any{
		"version": 3, "repo": "owner/repo", "default_branch": "main",
		"presets": []any{map[string]any{"app": "official", "name": "strict"}},
	})
	if err := os.WriteFile(filepath.Join(dgDir, "config.json"), cfgBytes, 0o600); err != nil {
		t.Fatalf("write config.json: %v", err)
	}

	// HarnessSync: nil must invoke defaultHarnessSync via AppHost!
	res, err := SyncProjectRules(context.Background(), projRoot, SyncRulesOptions{Env: env})
	if err != nil || !res.OK {
		t.Fatalf("SyncProjectRules defaultHarnessSync = (%+v, %v)", res, err)
	}
	if len(res.Written) != 1 || res.Written[0] != ".agents/rules/dg-preset-official--strict.md" {
		t.Fatalf("defaultHarnessSync written = %v, want [.agents/rules/dg-preset-official--strict.md]", res.Written)
	}
}

func TestSyncProjectRulesFallbackPrunesDoubleHyphenProviderPreset(t *testing.T) {
	homeDir := t.TempDir()
	stateDir := filepath.Join(homeDir, "state")
	projRoot := t.TempDir()
	rulesDir := filepath.Join(projRoot, ".managed-rules")
	env := &RuntimeEnv{HomeDir: homeDir, StateDir: stateDir, AppsDir: filepath.Join(homeDir, "apps"), PresetsDir: filepath.Join(homeDir, "presets")}
	t.Cleanup(func() { _ = ClearReadonlyTree(homeDir) })

	hcBytes, _ := json.Marshal(map[string]any{"rules_dir": rulesDir, "harnesses": []string{}})
	if err := os.WriteFile(filepath.Join(homeDir, "config.json"), hcBytes, 0o600); err != nil {
		t.Fatalf("write home config: %v", err)
	}
	installTestApp(t, homeDir, "fg-app", []string{"forge"}, "# Forge\n", "")
	installTestDirPreset(t, homeDir, "my--org", "strict", map[string]any{
		"version": 3,
		"apps":    map[string]any{"fg": map[string]any{"app": "fg-app", "enabled": true}},
	}, "# Double Hyphen Provider Guidance\n")

	dgDir := filepath.Join(projRoot, ".delivery-gate")
	if err := os.MkdirAll(dgDir, 0o755); err != nil {
		t.Fatalf("mkdir .delivery-gate: %v", err)
	}
	cfgWithPreset, _ := json.Marshal(map[string]any{
		"version": 3, "repo": "owner/repo", "default_branch": "main",
		"presets": []any{map[string]any{"app": "my--org", "name": "strict"}},
	})
	if err := os.WriteFile(filepath.Join(dgDir, "config.json"), cfgWithPreset, 0o600); err != nil {
		t.Fatalf("write config.json: %v", err)
	}

	slug := ProjectSlug(projRoot, "owner/repo")
	presetFile := filepath.Join(rulesDir, slug, "dg-preset-my--org--strict.md")

	// Tick 1: sync writes dg-preset-my--org--strict.md.
	res1, err := SyncProjectRules(context.Background(), projRoot, SyncRulesOptions{Env: env})
	if err != nil || !pathExists(presetFile) {
		t.Fatalf("Tick 1 sync = (%+v, %v); presetFile exists=%v", res1, err, pathExists(presetFile))
	}

	// Tick 2: remove preset from config; re-sync must prune dg-preset-my--org--strict.md.
	cfgWithoutPreset, _ := json.Marshal(map[string]any{
		"version": 3, "repo": "owner/repo", "default_branch": "main",
		"apps": map[string]any{"fg": map[string]any{"app": "fg-app", "enabled": true}},
	})
	if err := os.WriteFile(filepath.Join(dgDir, "config.json"), cfgWithoutPreset, 0o600); err != nil {
		t.Fatalf("write config.json without preset: %v", err)
	}
	res2, err := SyncProjectRules(context.Background(), projRoot, SyncRulesOptions{Env: env})
	if err != nil || len(res2.Pruned) != 1 || res2.Pruned[0] != presetFile {
		t.Fatalf("Tick 2 sync = (%+v, %v), want pruned [%s]", res2, err, presetFile)
	}
	if pathExists(presetFile) {
		t.Fatalf("stale double-hyphen provider preset file was not pruned: %s", presetFile)
	}
}
