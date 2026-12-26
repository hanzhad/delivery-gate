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

func stageVersionedAppForTest(t *testing.T, home, name string, files map[string]string) (*StagedAppRevision, map[string]any) {
	t.Helper()
	stageDir, err := NewAppStageDir(home, name)
	if err != nil {
		t.Fatalf("NewAppStageDir(%s): %v", name, err)
	}
	for rel, content := range files {
		full := filepath.Join(stageDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", full, err)
		}
		mode := os.FileMode(0o600)
		if strings.HasSuffix(rel, ".sh") {
			mode = 0o700
		}
		if err := os.WriteFile(full, []byte(content), mode); err != nil {
			t.Fatalf("write %s: %v", full, err)
		}
	}
	rev, err := StageAppRevision(home, name, stageDir)
	if err != nil {
		t.Fatalf("StageAppRevision(%s): %v", name, err)
	}
	ent := map[string]any{
		"api_version": 1,
		"kind":        "script",
		"source":      "local",
		"entrypoint":  "run.sh",
		"revision":    rev.Revision,
		"dir":         rev.RelDir,
		"files":       rev.Files,
	}
	return rev, ent
}

func TestAppRegistryUsesSnapshotRevisionDirWithoutLegacyPath(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	root := t.TempDir()
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	manifestJSON := `{"name":"rev-app","api_version":1,"provides":["hooks"],"aliases":["rev-alias"]}`
	appRev, ent := stageVersionedAppForTest(t, home, "rev-app", map[string]string{
		"app.json": manifestJSON,
		"run.sh":   "#!/bin/sh\nexit 0\n",
	})
	if _, err := UpdateAppsLock(home, func(d map[string]any) error {
		d["apps"].(map[string]any)["rev-app"] = ent
		return nil
	}); err != nil {
		t.Fatalf("UpdateAppsLock: %v", err)
	}

	legacyDir := filepath.Join(home, "apps", "rev-app")
	if pathExists(legacyDir) {
		t.Fatalf("legacy dir must not exist: %s", legacyDir)
	}

	snap, err := ReadAppsLockSnapshot(home)
	if err != nil {
		t.Fatalf("ReadAppsLockSnapshot: %v", err)
	}

	reg := NewAppRegistry(AppRegistryOptions{
		HomeDir:     home,
		ProjectRoot: root,
		Lock:        snap,
	})
	defer reg.Close()

	lockData := snap.RawClone()
	mf, err := reg.loadManifest("rev-app", lockData)
	if err != nil {
		t.Fatalf("reg.loadManifest(rev-app): %v", err)
	}
	if strVal(mf["name"]) != "rev-app" {
		t.Fatalf("manifest name = %q, want rev-app", strVal(mf["name"]))
	}

	am := reg.aliasMap(lockData)
	if am["rev-alias"] != "rev-app" {
		t.Fatalf("aliasMap[rev-alias] = %q, want rev-app", am["rev-alias"])
	}

	proc, err := reg.Host().Process("rev-app", nil)
	if err != nil {
		t.Fatalf("reg.Host().Process(rev-app): %v", err)
	}
	if proc.dir != appRev.AbsDir {
		t.Fatalf("proc.dir = %q, want %q", proc.dir, appRev.AbsDir)
	}
}

func TestAppHostDoesNotFallbackToLegacyAppDir(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	revDir := filepath.Join(t.TempDir(), "custom-rev-dir")
	if err := os.MkdirAll(revDir, 0o700); err != nil {
		t.Fatalf("mkdir revDir: %v", err)
	}

	host := NewAppHost(AppHostConfig{
		HomeDir:     home,
		ProjectRoot: t.TempDir(),
		Resolver: func(homeDir, appName string) (ResolvedApp, error) {
			return ResolvedApp{
				AppName: appName,
				Kind:    "script",
				AppDir:  revDir,
				Command: []string{"/bin/sh"},
			}, nil
		},
	})
	defer host.Close()

	proc, err := host.Process("ver-app", nil)
	if err != nil {
		t.Fatalf("host.Process: %v", err)
	}
	if proc.dir != revDir {
		t.Fatalf("proc.dir = %q, want %q (must not fall back to legacy home/apps dir)", proc.dir, revDir)
	}
}

func TestReadCatalogDocLocalUsesRevisionDirsAndRejectsUnsafePaths(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	_, appEnt := stageVersionedAppForTest(t, home, "local-doc-app", map[string]string{
		"app.json":  `{"name":"local-doc-app","api_version":1}`,
		"run.sh":    "#!/bin/sh\nexit 0\n",
		"README.md": "hello from versioned app",
	})

	presetJSON := []byte(`{"version":4}`)
	agentsMD := []byte("hello from versioned preset")
	pRev, err := StagePresetRevision(home, "local", "local-preset", presetJSON, agentsMD, true)
	if err != nil {
		t.Fatalf("StagePresetRevision: %v", err)
	}

	if _, err := UpdateAppsLock(home, func(d map[string]any) error {
		d["apps"].(map[string]any)["local-doc-app"] = appEnt
		d["presets"].(map[string]any)["local/local-preset"] = map[string]any{
			"source":   "local",
			"revision": pRev.Revision,
			"path":     pRev.RelPath,
			"sha256":   pRev.SHA256,
			"files":    pRev.Files,
		}
		return nil
	}); err != nil {
		t.Fatalf("UpdateAppsLock: %v", err)
	}

	if pathExists(filepath.Join(home, "apps", "local-doc-app")) {
		t.Fatalf("legacy app dir must not exist")
	}
	if pathExists(filepath.Join(home, "presets", "local", "local-preset")) {
		t.Fatalf("legacy preset dir must not exist")
	}

	appDoc, err := ReadCatalogDoc(home, "local", "apps/local-doc-app/README.md", MarketplaceNet{})
	if err != nil {
		t.Fatalf("ReadCatalogDoc(app): %v", err)
	}
	if string(appDoc) != "hello from versioned app" {
		t.Fatalf("appDoc = %q", string(appDoc))
	}

	presetDoc, err := ReadCatalogDoc(home, "local", "presets/local-preset/AGENTS.md", MarketplaceNet{})
	if err != nil {
		t.Fatalf("ReadCatalogDoc(preset): %v", err)
	}
	if string(presetDoc) != "hello from versioned preset" {
		t.Fatalf("presetDoc = %q", string(presetDoc))
	}

	// Reject traversal.
	if _, err := ReadCatalogDoc(home, "local", "../secret.txt", MarketplaceNet{}); err == nil {
		t.Fatalf("expected error for traversal path")
	}
	if _, err := ReadCatalogDoc(home, "local", "apps/local-doc-app/../../secret.txt", MarketplaceNet{}); err == nil {
		t.Fatalf("expected error for nested traversal path")
	}

	// Reject symlink inside legacy fallback location if created.
	outside := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatalf("write outside: %v", err)
	}
	symApp := filepath.Join(home, "apps", "sym-app")
	if err := os.MkdirAll(symApp, 0o700); err != nil {
		t.Fatalf("mkdir symApp: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(symApp, "README.md")); err == nil {
		if _, err := ReadCatalogDoc(home, "local", "apps/sym-app/README.md", MarketplaceNet{}); err == nil {
			t.Fatalf("expected error for symlink doc")
		}
	}
}

func TestSyncRulesAcceptsSnapshotLockForVersionedApps(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	root := t.TempDir()
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	_, ruleAppEnt := stageVersionedAppForTest(t, home, "rule-app", map[string]string{
		"app.json":  `{"name":"rule-app","api_version":1,"provides":["skill"],"scopes":["global","project"]}`,
		"AGENTS.md": "rule-app agents doc",
		"SKILL.md":  "rule-app skill doc",
	})
	ruleAppEnt["kind"] = "skill"
	delete(ruleAppEnt, "entrypoint")

	_, fgAppEnt := stageVersionedAppForTest(t, home, "fg-app", map[string]string{
		"app.json": `{"name":"fg-app","api_version":1,"provides":["forge"],"entry":["run.sh"]}`,
		"run.sh":   "#!/bin/sh\nexit 0\n",
	})
	if _, err := UpdateAppsLock(home, func(d map[string]any) error {
		d["apps"].(map[string]any)["rule-app"] = ruleAppEnt
		d["apps"].(map[string]any)["fg-app"] = fgAppEnt
		return nil
	}); err != nil {
		t.Fatalf("UpdateAppsLock: %v", err)
	}

	homeCfg := map[string]any{
		"version":   4,
		"harnesses": []string{},
		"apps": map[string]any{
			"rule-app": map[string]any{"app": "rule-app", "enabled": true},
		},
	}
	rawHC, _ := json.Marshal(homeCfg)
	if err := os.WriteFile(filepath.Join(home, "config.json"), rawHC, 0o600); err != nil {
		t.Fatalf("write home config.json: %v", err)
	}

	dgDir := filepath.Join(root, ".delivery-gate")
	if err := os.MkdirAll(dgDir, 0o700); err != nil {
		t.Fatalf("mkdir .delivery-gate: %v", err)
	}
	projCfg := `{"version":4,"repo":"owner/repo","default_branch":"main","apps":{"fg":{"app":"fg-app","enabled":true},"rule-app":{"app":"rule-app","enabled":true}}}`
	if err := os.WriteFile(filepath.Join(dgDir, "config.json"), []byte(projCfg), 0o600); err != nil {
		t.Fatalf("write project config.json: %v", err)
	}

	snap, err := ReadAppsLockSnapshot(home)
	if err != nil {
		t.Fatalf("ReadAppsLockSnapshot: %v", err)
	}

	env := &RuntimeEnv{
		HomeDir:    home,
		StateDir:   filepath.Join(home, "state"),
		AppsDir:    filepath.Join(home, "apps"),
		PresetsDir: filepath.Join(home, "presets"),
	}

	opts := SyncRulesOptions{
		Env:  env,
		Lock: snap,
		HarnessSync: func(ctx context.Context, harnessName string, req HarnessSyncRequest) (map[string]any, error) {
			return map[string]any{"written": []string{}}, nil
		},
	}

	gRes, err := SyncGlobalRules(context.Background(), opts)
	if err != nil {
		t.Fatalf("SyncGlobalRules with Lock: %v", err)
	}
	if !gRes.OK || len(gRes.RulesApps) != 1 || gRes.RulesApps[0] != "rule-app" {
		t.Fatalf("SyncGlobalRules result = %+v, want rule-app in RulesApps", gRes)
	}

	pRes, err := SyncProjectRules(context.Background(), root, opts)
	if err != nil {
		t.Fatalf("SyncProjectRules with Lock: %v", err)
	}
	if !pRes.OK || len(pRes.RulesApps) != 1 || pRes.RulesApps[0] != "rule-app" {
		t.Fatalf("SyncProjectRules result = %+v, want rule-app in RulesApps", pRes)
	}
}

func TestSnapshotVerifyAppStaleVsLiveTamper(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	rev1, ent1 := stageVersionedAppForTest(t, home, "stale-app", map[string]string{
		"app.json": `{"name":"stale-app","api_version":1}`,
		"run.sh":   "#!/bin/sh\necho v1\n",
	})
	if _, err := UpdateAppsLock(home, func(d map[string]any) error {
		d["apps"].(map[string]any)["stale-app"] = ent1
		return nil
	}); err != nil {
		t.Fatalf("UpdateAppsLock v1: %v", err)
	}
	snap1, err := ReadAppsLockSnapshot(home)
	if err != nil {
		t.Fatalf("ReadAppsLockSnapshot v1: %v", err)
	}

	rev2, ent2 := stageVersionedAppForTest(t, home, "stale-app", map[string]string{
		"app.json": `{"name":"stale-app","api_version":1}`,
		"run.sh":   "#!/bin/sh\necho v2\n",
	})
	if _, err := UpdateAppsLock(home, func(d map[string]any) error {
		d["apps"].(map[string]any)["stale-app"] = ent2
		return nil
	}); err != nil {
		t.Fatalf("UpdateAppsLock v2: %v", err)
	}

	// Remove v1 dir after lock moved to v2 -> stale snapshot -> BLOCKED_INFRA.
	_ = ClearReadonlyTree(rev1.AbsDir)
	if err := os.RemoveAll(rev1.AbsDir); err != nil {
		t.Fatalf("remove rev1: %v", err)
	}
	_, err = snap1.VerifyApp("stale-app")
	var te *TrustError
	if !errors.As(err, &te) || te.Code != "BLOCKED_INFRA" {
		t.Fatalf("stale VerifyApp err = %v (code=%v), want BLOCKED_INFRA", err, func() string {
			if te != nil {
				return te.Code
			}
			return ""
		}())
	}

	// Remove v2 dir while lock still points to v2 -> live tamper -> TAMPER_DETECTED.
	snap2, err := ReadAppsLockSnapshot(home)
	if err != nil {
		t.Fatalf("ReadAppsLockSnapshot v2: %v", err)
	}
	_ = ClearReadonlyTree(rev2.AbsDir)
	if err := os.RemoveAll(rev2.AbsDir); err != nil {
		t.Fatalf("remove rev2: %v", err)
	}
	_, err = snap2.VerifyApp("stale-app")
	te = nil
	if !errors.As(err, &te) || te.Code != "TAMPER_DETECTED" {
		t.Fatalf("live tamper VerifyApp err = %v, want TAMPER_DETECTED", err)
	}
}

func TestSnapshotVerifyPresetStaleVsLiveTamper(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	pRev1, err := StagePresetRevision(home, "official", "stale-preset", []byte(`{"version":4,"desc":"v1"}`), nil, false)
	if err != nil {
		t.Fatalf("StagePresetRevision v1: %v", err)
	}
	if _, err := UpdateAppsLock(home, func(d map[string]any) error {
		d["presets"].(map[string]any)["official/stale-preset"] = map[string]any{
			"source": "official", "revision": pRev1.Revision,
			"path": pRev1.RelPath, "sha256": pRev1.SHA256,
		}
		return nil
	}); err != nil {
		t.Fatalf("UpdateAppsLock v1: %v", err)
	}
	snap1, err := ReadAppsLockSnapshot(home)
	if err != nil {
		t.Fatalf("ReadAppsLockSnapshot v1: %v", err)
	}

	pRev2, err := StagePresetRevision(home, "official", "stale-preset", []byte(`{"version":4,"desc":"v2"}`), nil, false)
	if err != nil {
		t.Fatalf("StagePresetRevision v2: %v", err)
	}
	if _, err := UpdateAppsLock(home, func(d map[string]any) error {
		d["presets"].(map[string]any)["official/stale-preset"] = map[string]any{
			"source": "official", "revision": pRev2.Revision,
			"path": pRev2.RelPath, "sha256": pRev2.SHA256,
		}
		return nil
	}); err != nil {
		t.Fatalf("UpdateAppsLock v2: %v", err)
	}

	// Remove v1 preset after lock moved to v2 -> stale snapshot -> BLOCKED_INFRA.
	_ = ClearReadonly(pRev1.AbsPath)
	if err := os.Remove(pRev1.AbsPath); err != nil {
		t.Fatalf("remove pRev1: %v", err)
	}
	_, err = snap1.VerifyPreset("official", "stale-preset", nil)
	var te *TrustError
	if !errors.As(err, &te) || te.Code != "BLOCKED_INFRA" {
		t.Fatalf("stale VerifyPreset err = %v, want BLOCKED_INFRA", err)
	}

	// Remove v2 preset while lock still points to v2 -> live tamper -> TAMPER_DETECTED.
	snap2, err := ReadAppsLockSnapshot(home)
	if err != nil {
		t.Fatalf("ReadAppsLockSnapshot v2: %v", err)
	}
	_ = ClearReadonly(pRev2.AbsPath)
	if err := os.Remove(pRev2.AbsPath); err != nil {
		t.Fatalf("remove pRev2: %v", err)
	}
	_, err = snap2.VerifyPreset("official", "stale-preset", nil)
	te = nil
	if !errors.As(err, &te) || te.Code != "TAMPER_DETECTED" {
		t.Fatalf("live tamper VerifyPreset err = %v, want TAMPER_DETECTED", err)
	}
}
