package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeLocalAppFixture(t *testing.T, dir, name, version, scriptBody string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	script := []byte(scriptBody)
	if err := os.WriteFile(filepath.Join(dir, "run.sh"), script, 0o700); err != nil {
		t.Fatal(err)
	}
	mf, err := json.MarshalIndent(map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        name,
		"version":     version,
		"entrypoint":  "run.sh",
		"provides":    []string{"guard"},
		"scopes":      []string{"project", "global"},
		"files":       map[string]any{"run.sh": shaHex(script)},
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "app.json"), append(mf, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
}

func assertNoOldBackups(t *testing.T, root string) {
	t.Helper()
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if strings.Contains(d.Name(), ".old.") {
			t.Errorf("unexpected legacy .old.* backup left on disk: %s", p)
		}
		return nil
	})
}

func assertRev16(t *testing.T, label, rev string) {
	t.Helper()
	if !trustRev16Re.MatchString(rev) {
		t.Fatalf("%s revision = %q, want 16-char lowercase hex", label, rev)
	}
}

func TestInstallAppWritesImmutableRevisionsAndPreservesOldSnapshot(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	scriptV1 := []byte("#!/bin/sh\necho v1\n")
	mfV1, _ := json.Marshal(map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        "demo-rev",
		"version":     "1.0.0",
		"entrypoint":  "run.sh",
		"files":       map[string]any{"run.sh": shaHex(scriptV1)},
	})
	idxV1, _ := json.Marshal(map[string]any{
		"schema": 1,
		"apps": map[string]any{
			"demo-rev": map[string]any{
				"version":         "1.0.0",
				"manifest_url":    "https://cdn.example.test/apps/demo-rev/app.json",
				"manifest_sha256": shaHex(mfV1),
			},
		},
	})

	urls := map[string][]byte{
		"https://cdn.example.test/index.json":             idxV1,
		"https://cdn.example.test/apps/demo-rev/app.json": mfV1,
		"https://cdn.example.test/apps/demo-rev/run.sh":   scriptV1,
	}
	netCfg := MarketplaceNet{
		OfficialIndexURL: "https://cdn.example.test/index.json",
		HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
			if b, ok := urls[rawURL]; ok {
				return b, nil
			}
			return nil, errors.New("404: " + rawURL)
		},
	}

	ent1, err := InstallApp(home, "demo-rev", InstallAppOptions{Net: netCfg})
	if err != nil {
		t.Fatalf("InstallApp v1 failed: %v", err)
	}
	rev1 := strVal(ent1["revision"])
	assertRev16(t, "v1", rev1)
	wantDir1 := "revs/apps/demo-rev/" + rev1
	if got := strVal(ent1["dir"]); got != wantDir1 {
		t.Fatalf("v1 entry dir = %q, want %q", got, wantDir1)
	}

	snapV1, err := ReadAppsLockSnapshot(home)
	if err != nil {
		t.Fatalf("ReadAppsLockSnapshot v1: %v", err)
	}
	lockEnt1, ok := snapV1.AppEntry("demo-rev")
	if !ok {
		t.Fatalf("snapV1 missing demo-rev")
	}
	if strVal(lockEnt1["revision"]) != rev1 || strVal(lockEnt1["dir"]) != wantDir1 {
		t.Fatalf("snapV1 entry = (rev=%q, dir=%q), want (rev=%q, dir=%q)", strVal(lockEnt1["revision"]), strVal(lockEnt1["dir"]), rev1, wantDir1)
	}
	if _, err := snapV1.VerifyApp("demo-rev"); err != nil {
		t.Fatalf("snapV1.VerifyApp before v2 failed: %v", err)
	}

	// Update remote fixture to v2 and reinstall.
	scriptV2 := []byte("#!/bin/sh\necho v2\n")
	mfV2, _ := json.Marshal(map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        "demo-rev",
		"version":     "2.0.0",
		"entrypoint":  "run.sh",
		"files":       map[string]any{"run.sh": shaHex(scriptV2)},
	})
	idxV2, _ := json.Marshal(map[string]any{
		"schema": 1,
		"apps": map[string]any{
			"demo-rev": map[string]any{
				"version":         "2.0.0",
				"manifest_url":    "https://cdn.example.test/apps/demo-rev/app.json",
				"manifest_sha256": shaHex(mfV2),
			},
		},
	})
	urls["https://cdn.example.test/index.json"] = idxV2
	urls["https://cdn.example.test/apps/demo-rev/app.json"] = mfV2
	urls["https://cdn.example.test/apps/demo-rev/run.sh"] = scriptV2

	ent2, err := InstallApp(home, "demo-rev", InstallAppOptions{Net: netCfg})
	if err != nil {
		t.Fatalf("InstallApp v2 failed: %v", err)
	}
	rev2 := strVal(ent2["revision"])
	assertRev16(t, "v2", rev2)
	if rev2 == rev1 {
		t.Fatalf("expected distinct revision for v2, both got %q", rev1)
	}
	wantDir2 := "revs/apps/demo-rev/" + rev2
	if got := strVal(ent2["dir"]); got != wantDir2 {
		t.Fatalf("v2 entry dir = %q, want %q", got, wantDir2)
	}

	// Both revisions must remain intact on disk during the two-phase GC window.
	if _, err := os.Stat(filepath.Join(home, filepath.FromSlash(wantDir1), "run.sh")); err != nil {
		t.Fatalf("v1 revision dir missing after v2 install: %v", err)
	}
	if _, err := os.Stat(filepath.Join(home, filepath.FromSlash(wantDir2), "run.sh")); err != nil {
		t.Fatalf("v2 revision dir missing after v2 install: %v", err)
	}
	assertNoOldBackups(t, home)

	// Reader holding snapV1 must still pass VerifyApp.
	va1, err := snapV1.VerifyApp("demo-rev")
	if err != nil {
		t.Fatalf("snapV1.VerifyApp after v2 install failed: %v", err)
	}
	gotV1, err := os.ReadFile(filepath.Join(va1.AppDir, "run.sh"))
	if err != nil || string(gotV1) != string(scriptV1) {
		t.Fatalf("v1 run.sh mutated or unreadable: (%q, %v)", string(gotV1), err)
	}

	snapV2, err := ReadAppsLockSnapshot(home)
	if err != nil {
		t.Fatalf("ReadAppsLockSnapshot v2: %v", err)
	}
	va2, err := snapV2.VerifyApp("demo-rev")
	if err != nil {
		t.Fatalf("snapV2.VerifyApp after v2 install failed: %v", err)
	}
	gotV2, err := os.ReadFile(filepath.Join(va2.AppDir, "run.sh"))
	if err != nil || string(gotV2) != string(scriptV2) {
		t.Fatalf("v2 run.sh unexpected: (%q, %v)", string(gotV2), err)
	}
}

func TestRegisterLocalAppWritesImmutableRevisions(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	srcDir := filepath.Join(t.TempDir(), "local-rev-src")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	v1Script := "#!/bin/sh\necho local-v1\n"
	writeLocalAppFixture(t, srcDir, "local-rev", "1.0.0", v1Script)

	ent1, err := RegisterLocalApp(home, srcDir, RegisterLocalAppOptions{
		Name:         "local-rev",
		ConfirmOwner: true,
	})
	if err != nil {
		t.Fatalf("RegisterLocalApp v1 failed: %v", err)
	}
	rev1 := strVal(ent1["revision"])
	assertRev16(t, "local-v1", rev1)
	wantDir1 := "revs/apps/local-rev/" + rev1
	if got := strVal(ent1["dir"]); got != wantDir1 {
		t.Fatalf("local v1 dir = %q, want %q", got, wantDir1)
	}
	snapV1, err := ReadAppsLockSnapshot(home)
	if err != nil {
		t.Fatalf("ReadAppsLockSnapshot local v1: %v", err)
	}

	// Re-register updated content.
	v2Script := "#!/bin/sh\necho local-v2\n"
	writeLocalAppFixture(t, srcDir, "local-rev", "1.1.0", v2Script)

	ent2, err := RegisterLocalApp(home, srcDir, RegisterLocalAppOptions{
		Name:         "local-rev",
		ConfirmOwner: true,
	})
	if err != nil {
		t.Fatalf("RegisterLocalApp v2 failed: %v", err)
	}
	rev2 := strVal(ent2["revision"])
	assertRev16(t, "local-v2", rev2)
	if rev2 == rev1 {
		t.Fatalf("expected distinct revision for local v2, both got %q", rev1)
	}
	wantDir2 := "revs/apps/local-rev/" + rev2
	if got := strVal(ent2["dir"]); got != wantDir2 {
		t.Fatalf("local v2 dir = %q, want %q", got, wantDir2)
	}
	assertNoOldBackups(t, home)

	// Old revision must remain untouched and verifiable via snapV1.
	va1, err := snapV1.VerifyApp("local-rev")
	if err != nil {
		t.Fatalf("snapV1.VerifyApp after re-register failed: %v", err)
	}
	gotV1, err := os.ReadFile(filepath.Join(va1.AppDir, "run.sh"))
	if err != nil || string(gotV1) != v1Script {
		t.Fatalf("local v1 run.sh mutated: (%q, %v)", string(gotV1), err)
	}

	snapV2, err := ReadAppsLockSnapshot(home)
	if err != nil {
		t.Fatalf("ReadAppsLockSnapshot local v2: %v", err)
	}
	va2, err := snapV2.VerifyApp("local-rev")
	if err != nil {
		t.Fatalf("snapV2.VerifyApp failed: %v", err)
	}
	gotV2, err := os.ReadFile(filepath.Join(va2.AppDir, "run.sh"))
	if err != nil || string(gotV2) != v2Script {
		t.Fatalf("local v2 run.sh unexpected: (%q, %v)", string(gotV2), err)
	}
}

func TestImportLocalPresetWritesImmutableRevision(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	// Flat preset.
	flatSrc := filepath.Join(t.TempDir(), "flat-p.json")
	if err := os.WriteFile(flatSrc, []byte(`{"version":4,"apps":{"alpha":{"enabled":true}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ImportLocalPreset(home, flatSrc, "flat-p"); err != nil {
		t.Fatalf("ImportLocalPreset flat failed: %v", err)
	}

	// Dir preset with AGENTS.md.
	dirSrc := filepath.Join(t.TempDir(), "dir-p")
	if err := os.MkdirAll(dirSrc, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirSrc, "preset.json"), []byte(`{"version":4,"apps":{"beta":{"enabled":true}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dirSrc, "AGENTS.md"), []byte("# Dir preset guidance\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ImportLocalPreset(home, dirSrc, "dir-p"); err != nil {
		t.Fatalf("ImportLocalPreset dir failed: %v", err)
	}

	snap, err := ReadAppsLockSnapshot(home)
	if err != nil {
		t.Fatalf("ReadAppsLockSnapshot: %v", err)
	}

	flatEnt, ok := snap.PresetEntry("local/flat-p")
	if !ok {
		t.Fatalf("missing local/flat-p in apps.lock.json")
	}
	flatRev := strVal(flatEnt["revision"])
	assertRev16(t, "local/flat-p", flatRev)
	wantFlatPath := "revs/presets/local/flat-p/" + flatRev + ".json"
	if got := strVal(flatEnt["path"]); got != wantFlatPath {
		t.Fatalf("local/flat-p path = %q, want %q", got, wantFlatPath)
	}
	if _, err := os.Stat(filepath.Join(home, filepath.FromSlash(wantFlatPath))); err != nil {
		t.Fatalf("flat preset revision file missing: %v", err)
	}
	if _, err := snap.VerifyPreset("local", "flat-p", nil); err != nil {
		t.Fatalf("VerifyPreset local/flat-p failed: %v", err)
	}

	dirEnt, ok := snap.PresetEntry("local/dir-p")
	if !ok {
		t.Fatalf("missing local/dir-p in apps.lock.json")
	}
	dirRev := strVal(dirEnt["revision"])
	assertRev16(t, "local/dir-p", dirRev)
	wantDirPath := "revs/presets/local/dir-p/" + dirRev + "/preset.json"
	if got := strVal(dirEnt["path"]); got != wantDirPath {
		t.Fatalf("local/dir-p path = %q, want %q", got, wantDirPath)
	}
	revDir := filepath.Join(home, "revs", "presets", "local", "dir-p", dirRev)
	if _, err := os.Stat(filepath.Join(revDir, "preset.json")); err != nil {
		t.Fatalf("dir preset preset.json missing: %v", err)
	}
	if _, err := os.Stat(filepath.Join(revDir, "AGENTS.md")); err != nil {
		t.Fatalf("dir preset AGENTS.md missing: %v", err)
	}
	if _, err := snap.VerifyPreset("local", "dir-p", nil); err != nil {
		t.Fatalf("VerifyPreset local/dir-p failed: %v", err)
	}
}

func TestRemoveAppLockOrderAndB4Guard(t *testing.T) {
	t.Run("LocalWithoutConfirmLeavesConfigUnchanged", func(t *testing.T) {
		home := filepath.Join(t.TempDir(), "dg-home")
		srcDir := filepath.Join(t.TempDir(), "local-rm-src")
		t.Cleanup(func() { _ = ClearReadonlyTree(home) })

		writeLocalAppFixture(t, srcDir, "local-rm", "1.0.0", "#!/bin/sh\necho hi\n")
		if _, err := RegisterLocalApp(home, srcDir, RegisterLocalAppOptions{
			Name:         "local-rm",
			ConfirmOwner: true,
		}); err != nil {
			t.Fatalf("RegisterLocalApp: %v", err)
		}

		cfgPath := filepath.Join(home, "config.json")
		cfgBefore := []byte("{\n  \"version\": 4,\n  \"apps\": {\n    \"local-rm\": {\"enabled\": true}\n  }\n}\n")
		if err := os.WriteFile(cfgPath, cfgBefore, 0o600); err != nil {
			t.Fatal(err)
		}

		var stdout, stderr bytes.Buffer
		cli := CLIContext{
			Stdout:      &stdout,
			Stderr:      &stderr,
			Cwd:         home,
			Env:         RuntimeEnv{HomeDir: home, StateDir: filepath.Join(home, "state")},
			HarnessSync: func(context.Context, string, HarnessSyncRequest) (map[string]any, error) { return nil, nil },
		}
		rc := RunAdminSubcommand(context.Background(), &cli, "app", []string{"remove", "local-rm"}, "json")
		if rc == 0 {
			t.Fatalf("expected non-zero exit code for local app remove without --confirm-owner, stdout=%s", stdout.String())
		}
		combined := stdout.String() + stderr.String()
		if !strings.Contains(combined, "NEEDS_OWNER") {
			t.Fatalf("expected NEEDS_OWNER in output, got: %s", combined)
		}

		cfgAfter, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatalf("read config.json after rejected remove: %v", err)
		}
		if !bytes.Equal(cfgAfter, cfgBefore) {
			t.Fatalf("B4 violation: config.json was modified on rejected local app remove!\nbefore: %s\nafter:  %s", cfgBefore, cfgAfter)
		}
		snap, err := ReadAppsLockSnapshot(home)
		if err != nil {
			t.Fatalf("ReadAppsLockSnapshot: %v", err)
		}
		if _, ok := snap.AppEntry("local-rm"); !ok {
			t.Fatalf("local-rm was removed from apps.lock.json despite missing --confirm-owner")
		}
	})

	t.Run("ConfirmedRemoveCleansConfigAndPreservesRevisionForSnapshot", func(t *testing.T) {
		home := filepath.Join(t.TempDir(), "dg-home")
		srcDir := filepath.Join(t.TempDir(), "local-rm2-src")
		t.Cleanup(func() { _ = ClearReadonlyTree(home) })

		writeLocalAppFixture(t, srcDir, "local-rm2", "1.0.0", "#!/bin/sh\necho hi\n")
		if _, err := RegisterLocalApp(home, srcDir, RegisterLocalAppOptions{
			Name:         "local-rm2",
			ConfirmOwner: true,
		}); err != nil {
			t.Fatalf("RegisterLocalApp: %v", err)
		}
		snapBefore, err := ReadAppsLockSnapshot(home)
		if err != nil {
			t.Fatalf("ReadAppsLockSnapshot before remove: %v", err)
		}

		cfgPath := filepath.Join(home, "config.json")
		if err := os.WriteFile(cfgPath, []byte(`{"version":4,"apps":{"local-rm2":{"enabled":true}}}`+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}

		var stdout, stderr bytes.Buffer
		cli := CLIContext{
			Stdout:      &stdout,
			Stderr:      &stderr,
			Cwd:         home,
			Env:         RuntimeEnv{HomeDir: home, StateDir: filepath.Join(home, "state")},
			HarnessSync: func(context.Context, string, HarnessSyncRequest) (map[string]any, error) { return nil, nil },
		}
		rc := RunAdminSubcommand(context.Background(), &cli, "app", []string{"remove", "local-rm2", "--confirm-owner"}, "json")
		if rc != 0 {
			t.Fatalf("app remove --confirm-owner failed (rc=%d): stdout=%s stderr=%s", rc, stdout.String(), stderr.String())
		}

		cfgBytes, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatalf("read config.json: %v", err)
		}
		var cfg map[string]any
		if err := json.Unmarshal(cfgBytes, &cfg); err != nil {
			t.Fatalf("unmarshal config.json: %v", err)
		}
		if apps, _ := cfg["apps"].(map[string]any); apps["local-rm2"] != nil {
			t.Fatalf("config.json still contains local-rm2: %#v", apps)
		}

		snapAfter, err := ReadAppsLockSnapshot(home)
		if err != nil {
			t.Fatalf("ReadAppsLockSnapshot after remove: %v", err)
		}
		if _, ok := snapAfter.AppEntry("local-rm2"); ok {
			t.Fatalf("local-rm2 still present in apps.lock.json after remove")
		}

		// Two-phase GC must keep the old revision dir intact for in-flight snapshots.
		if _, err := snapBefore.VerifyApp("local-rm2"); err != nil {
			t.Fatalf("snapBefore.VerifyApp failed immediately after RemoveApp (expected two-phase GC): %v", err)
		}
	})
}

func TestRemovePresetUnlocksBeforeTwoPhaseGC(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	presetSrc := filepath.Join(t.TempDir(), "rm-preset.json")
	if err := os.WriteFile(presetSrc, []byte(`{"version":4,"apps":{"gamma":{"enabled":true}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ImportLocalPreset(home, presetSrc, "rm-preset"); err != nil {
		t.Fatalf("ImportLocalPreset: %v", err)
	}
	snapBefore, err := ReadAppsLockSnapshot(home)
	if err != nil {
		t.Fatalf("ReadAppsLockSnapshot before remove: %v", err)
	}

	removed, err := RemovePreset(home, "local/rm-preset")
	if err != nil {
		t.Fatalf("RemovePreset failed: %v", err)
	}
	if removed != "local/rm-preset" {
		t.Fatalf("RemovePreset returned %q, want local/rm-preset", removed)
	}

	snapAfter, err := ReadAppsLockSnapshot(home)
	if err != nil {
		t.Fatalf("ReadAppsLockSnapshot after remove: %v", err)
	}
	if _, ok := snapAfter.PresetEntry("local/rm-preset"); ok {
		t.Fatalf("local/rm-preset still present in apps.lock.json after RemovePreset")
	}

	// Older snapshot must still verify the revision file (two-phase GC).
	if _, err := snapBefore.VerifyPreset("local", "rm-preset", nil); err != nil {
		t.Fatalf("snapBefore.VerifyPreset failed immediately after RemovePreset (expected two-phase GC): %v", err)
	}
}
