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
