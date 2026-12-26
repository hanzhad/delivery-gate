package runtime

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

func TestReadAppsLockSnapshotMissingAndImmutability(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	emptySnap, err := ReadAppsLockSnapshot(home)
	if err != nil {
		t.Fatalf("ReadAppsLockSnapshot missing: %v", err)
	}
	if len(emptySnap.AppNames()) != 0 || len(emptySnap.PresetKeys()) != 0 {
		t.Fatalf("expected empty snapshot, got apps=%v presets=%v", emptySnap.AppNames(), emptySnap.PresetKeys())
	}

	// Stage a versioned app and flat preset.
	stageDir, err := NewAppStageDir(home, "snap-app")
	if err != nil {
		t.Fatalf("NewAppStageDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, "run.sh"), []byte("#!/bin/sh\necho ok\n"), 0o700); err != nil {
		t.Fatalf("write run.sh: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, "app.json"), []byte(`{"name":"snap-app","api_version":1}`), 0o600); err != nil {
		t.Fatalf("write app.json: %v", err)
	}
	appRev, err := StageAppRevision(home, "snap-app", stageDir)
	if err != nil {
		t.Fatalf("StageAppRevision: %v", err)
	}
	presetRev, err := StagePresetRevision(home, "official", "snap-preset", []byte(`{"version":4}`), nil, false)
	if err != nil {
		t.Fatalf("StagePresetRevision: %v", err)
	}

	if _, err := UpdateAppsLock(home, func(d map[string]any) error {
		d["apps"].(map[string]any)["snap-app"] = map[string]any{
			"api_version": 1, "kind": "script", "source": "official", "entrypoint": "run.sh",
			"revision": appRev.Revision, "dir": appRev.RelDir, "files": appRev.Files,
		}
		d["apps"].(map[string]any)["virtual-only"] = map[string]any{
			"api_version": 1, "kind": "presets", "source": "official", "files": map[string]any{},
		}
		d["presets"].(map[string]any)["official/snap-preset"] = map[string]any{
			"source": "official", "revision": presetRev.Revision,
			"path": presetRev.RelPath, "sha256": presetRev.SHA256,
		}
		return nil
	}); err != nil {
		t.Fatalf("UpdateAppsLock: %v", err)
	}

	snap, err := ReadAppsLockSnapshot(home)
	if err != nil {
		t.Fatalf("ReadAppsLockSnapshot: %v", err)
	}

	names := snap.AppNames()
	if !slices.Contains(names, "snap-app") || !slices.Contains(names, "virtual-only") {
		t.Fatalf("AppNames = %v", names)
	}
	pkeys := snap.PresetKeys()
	if len(pkeys) != 1 || pkeys[0] != "official/snap-preset" {
		t.Fatalf("PresetKeys = %v", pkeys)
	}

	// Mutating returned copies must never affect the snapshot.
	names[0] = "mutated"
	ent, ok := snap.AppEntry("snap-app")
	if !ok {
		t.Fatalf("AppEntry(snap-app) missing")
	}
	ent["source"] = "mutated"
	ent["files"].(map[string]any)["evil"] = strings.Repeat("f", 64)
	pent, ok := snap.PresetEntry("official/snap-preset")
	if !ok {
		t.Fatalf("PresetEntry missing")
	}
	pent["source"] = "mutated"
	rawClone := snap.RawClone()
	delete(rawClone["apps"].(map[string]any), "snap-app")

	if ent2, _ := snap.AppEntry("snap-app"); ent2["source"] != "official" || ent2["files"].(map[string]any)["evil"] != nil {
		t.Fatalf("snapshot AppEntry was mutated through returned copy: %#v", ent2)
	}
	if pent2, _ := snap.PresetEntry("official/snap-preset"); pent2["source"] != "official" {
		t.Fatalf("snapshot PresetEntry was mutated through returned copy: %#v", pent2)
	}
	if !slices.Contains(snap.AppNames(), "snap-app") {
		t.Fatalf("snapshot AppNames was mutated through returned slice or RawClone")
	}

	// Concurrent reads must be race-free.
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = snap.AppNames()
			_ = snap.PresetKeys()
			_, _ = snap.AppEntry("snap-app")
			_, _ = snap.PresetEntry("official/snap-preset")
			_ = snap.RawClone()
			_, _ = snap.AppDir("snap-app")
		}()
	}
	wg.Wait()
}

func TestSnapshotAppDirVerifyAppAndVerifyPreset(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	// Create legacy app on disk.
	legacyDir := filepath.Join(home, "apps", "legacy-app")
	if err := os.MkdirAll(legacyDir, 0o700); err != nil {
		t.Fatalf("mkdir legacyDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(legacyDir, "run.sh"), []byte("#!/bin/sh\necho leg\n"), 0o700); err != nil {
		t.Fatalf("write legacy run.sh: %v", err)
	}
	legSHA, err := SHA256File(filepath.Join(legacyDir, "run.sh"))
	if err != nil {
		t.Fatalf("sha legacy run.sh: %v", err)
	}

	// Stage versioned app.
	stageDir, err := NewAppStageDir(home, "rev-app")
	if err != nil {
		t.Fatalf("NewAppStageDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, "run.sh"), []byte("#!/bin/sh\necho rev\n"), 0o700); err != nil {
		t.Fatalf("write rev run.sh: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, "app.json"), []byte(`{"name":"rev-app","api_version":1}`), 0o600); err != nil {
		t.Fatalf("write rev app.json: %v", err)
	}
	appRev, err := StageAppRevision(home, "rev-app", stageDir)
	if err != nil {
		t.Fatalf("StageAppRevision: %v", err)
	}

	// Stage versioned flat preset.
	presetRev, err := StagePresetRevision(home, "official", "combo", []byte(`{"version":4,"tag":"flat"}`), nil, false)
	if err != nil {
		t.Fatalf("StagePresetRevision flat: %v", err)
	}

	// Create conflicting dir preset on disk at the same revision parent to prove VerifyPreset does not probe.
	conflictDir := filepath.Join(home, "revs", "presets", "official", "combo", presetRev.Revision)
	if err := os.MkdirAll(conflictDir, 0o700); err != nil {
		t.Fatalf("mkdir conflict dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(conflictDir, "preset.json"), []byte(`{"version":4,"tag":"dir"}`), 0o600); err != nil {
		t.Fatalf("write conflict preset.json: %v", err)
	}

	// Build an uncommitted snapshot via NewSnapshotFromMap.
	uncommitted := map[string]any{
		"schema": 1,
		"apps": map[string]any{
			"rev-app": map[string]any{
				"api_version": 1, "kind": "script", "source": "official", "entrypoint": "run.sh",
				"revision": appRev.Revision, "dir": appRev.RelDir, "files": appRev.Files,
			},
			"legacy-app": map[string]any{
				"api_version": 1, "kind": "script", "source": "official", "entrypoint": "run.sh",
				"files": map[string]any{"run.sh": legSHA},
			},
			"vp-app": map[string]any{
				"api_version": 1, "kind": "presets", "source": "official", "files": map[string]any{},
			},
		},
		"presets": map[string]any{
			"official/combo": map[string]any{
				"source": "official", "revision": presetRev.Revision,
				"path": presetRev.RelPath, "sha256": presetRev.SHA256,
			},
		},
	}

	snap, err := NewSnapshotFromMap(home, uncommitted)
	if err != nil {
		t.Fatalf("NewSnapshotFromMap: %v", err)
	}

	// AppDir for versioned, legacy, and virtual entries.
	gotRevDir, err := snap.AppDir("rev-app")
	if err != nil || filepath.Clean(gotRevDir) != filepath.Clean(appRev.AbsDir) {
		t.Fatalf("AppDir(rev-app) = (%q, %v), want %q", gotRevDir, err, appRev.AbsDir)
	}
	gotLegDir, err := snap.AppDir("legacy-app")
	if err != nil || filepath.Clean(gotLegDir) != filepath.Clean(legacyDir) {
		t.Fatalf("AppDir(legacy-app) = (%q, %v), want %q", gotLegDir, err, legacyDir)
	}
	gotVPDir, err := snap.AppDir("vp-app")
	if err != nil || gotVPDir != "" {
		t.Fatalf("AppDir(vp-app) = (%q, %v), want (\"\", nil)", gotVPDir, err)
	}

	// VerifyApp single-pass returns AppDir, Entry, Manifest.
	va, err := snap.VerifyApp("rev-app")
	if err != nil {
		t.Fatalf("VerifyApp(rev-app): %v", err)
	}
	if filepath.Clean(va.AppDir) != filepath.Clean(appRev.AbsDir) {
		t.Fatalf("VerifyApp AppDir = %q, want %q", va.AppDir, appRev.AbsDir)
	}
	if va.Entry["revision"] != appRev.Revision {
		t.Fatalf("VerifyApp Entry missing revision: %#v", va.Entry)
	}
	if va.Manifest["name"] != "rev-app" {
		t.Fatalf("VerifyApp Manifest = %#v", va.Manifest)
	}

	// Unlocked app -> BLOCKED_INFRA.
	if _, err := snap.VerifyApp("not-installed"); err == nil {
		t.Fatalf("VerifyApp(not-installed) succeeded, want BLOCKED_INFRA")
	} else {
		assertTrustErr(t, err, "BLOCKED_INFRA")
	}

	// VerifyPreset resolves ent["path"] directly without ambiguous preset error.
	vp, err := snap.VerifyPreset("official", "combo", nil)
	if err != nil {
		t.Fatalf("VerifyPreset(official/combo) failed: %v", err)
	}
	if filepath.Clean(vp.Path) != filepath.Clean(presetRev.AbsPath) {
		t.Fatalf("VerifyPreset Path = %q, want %q", vp.Path, presetRev.AbsPath)
	}
}

func TestSnapshotIsSupersededPerEntryAndTamperedLock(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	// Stage app-a v1 and v2, and preset p1.
	stageA1, err := NewAppStageDir(home, "app-a")
	if err != nil {
		t.Fatalf("NewAppStageDir a1: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stageA1, "run.sh"), []byte("#!/bin/sh\necho v1\n"), 0o700); err != nil {
		t.Fatalf("write a1: %v", err)
	}
	a1, err := StageAppRevision(home, "app-a", stageA1)
	if err != nil {
		t.Fatalf("StageAppRevision a1: %v", err)
	}

	stageA2, err := NewAppStageDir(home, "app-a")
	if err != nil {
		t.Fatalf("NewAppStageDir a2: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stageA2, "run.sh"), []byte("#!/bin/sh\necho v2\n"), 0o700); err != nil {
		t.Fatalf("write a2: %v", err)
	}
	a2, err := StageAppRevision(home, "app-a", stageA2)
	if err != nil {
		t.Fatalf("StageAppRevision a2: %v", err)
	}

	p1, err := StagePresetRevision(home, "official", "p1", []byte(`{"version":4,"n":1}`), nil, false)
	if err != nil {
		t.Fatalf("StagePresetRevision p1: %v", err)
	}

	if _, err := UpdateAppsLock(home, func(d map[string]any) error {
		d["apps"].(map[string]any)["app-a"] = map[string]any{
			"api_version": 1, "kind": "script", "source": "official", "entrypoint": "run.sh",
			"revision": a1.Revision, "dir": a1.RelDir, "files": a1.Files,
		}
		d["presets"].(map[string]any)["official/p1"] = map[string]any{
			"source": "official", "revision": p1.Revision,
			"path": p1.RelPath, "sha256": p1.SHA256,
		}
		return nil
	}); err != nil {
		t.Fatalf("seed lock: %v", err)
	}

	snap, err := ReadAppsLockSnapshot(home)
	if err != nil {
		t.Fatalf("ReadAppsLockSnapshot: %v", err)
	}

	// Update an unrelated app -> app-a and official/p1 are NOT superseded.
	if _, err := UpdateAppsLock(home, func(d map[string]any) error {
		d["apps"].(map[string]any)["unrelated"] = map[string]any{
			"api_version": 1, "kind": "presets", "source": "official", "files": map[string]any{},
		}
		return nil
	}); err != nil {
		t.Fatalf("update unrelated: %v", err)
	}
	if sup, err := snap.IsAppSuperseded("app-a"); err != nil || sup {
		t.Fatalf("IsAppSuperseded(app-a) after unrelated change = (%v, %v), want (false, nil)", sup, err)
	}
	if sup, err := snap.IsPresetSuperseded("official/p1"); err != nil || sup {
		t.Fatalf("IsPresetSuperseded(official/p1) after unrelated change = (%v, %v), want (false, nil)", sup, err)
	}

	// Update app-a to v2 and remove official/p1 -> both report superseded=true.
	if _, err := UpdateAppsLock(home, func(d map[string]any) error {
		d["apps"].(map[string]any)["app-a"] = map[string]any{
			"api_version": 1, "kind": "script", "source": "official", "entrypoint": "run.sh",
			"revision": a2.Revision, "dir": a2.RelDir, "files": a2.Files,
		}
		delete(d["presets"].(map[string]any), "official/p1")
		return nil
	}); err != nil {
		t.Fatalf("update app-a and delete p1: %v", err)
	}
	if sup, err := snap.IsAppSuperseded("app-a"); err != nil || !sup {
		t.Fatalf("IsAppSuperseded(app-a) after rev change = (%v, %v), want (true, nil)", sup, err)
	}
	if sup, err := snap.IsPresetSuperseded("official/p1"); err != nil || !sup {
		t.Fatalf("IsPresetSuperseded(official/p1) after delete = (%v, %v), want (true, nil)", sup, err)
	}

	// Tampered on-disk lockfile -> returns TAMPER_DETECTED.
	_ = ClearReadonly(AppsLockPath(home))
	if err := os.WriteFile(AppsLockPath(home), []byte("{corrupt"), 0o600); err != nil {
		t.Fatalf("corrupt lock: %v", err)
	}
	if _, err := snap.IsAppSuperseded("app-a"); err == nil {
		t.Fatalf("IsAppSuperseded with tampered lock succeeded, want TAMPER_DETECTED")
	} else {
		assertTrustErr(t, err, "TAMPER_DETECTED")
	}
	if _, err := snap.IsPresetSuperseded("official/p1"); err == nil {
		t.Fatalf("IsPresetSuperseded with tampered lock succeeded, want TAMPER_DETECTED")
	} else {
		assertTrustErr(t, err, "TAMPER_DETECTED")
	}
}
