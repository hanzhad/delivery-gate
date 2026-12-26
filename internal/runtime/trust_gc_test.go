package runtime

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestGCRevisionsTwoPhaseRetirementAndStageGraceTTL(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	// Stage two revisions: liveRev (referenced) and oldRev (unreferenced).
	stageLive, err := NewAppStageDir(home, "gc-app")
	if err != nil {
		t.Fatalf("NewAppStageDir live: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stageLive, "run.sh"), []byte("#!/bin/sh\necho live\n"), 0o700); err != nil {
		t.Fatalf("write live run.sh: %v", err)
	}
	liveRev, err := StageAppRevision(home, "gc-app", stageLive)
	if err != nil {
		t.Fatalf("StageAppRevision live: %v", err)
	}

	stageOld, err := NewAppStageDir(home, "gc-app")
	if err != nil {
		t.Fatalf("NewAppStageDir old: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stageOld, "run.sh"), []byte("#!/bin/sh\necho old\n"), 0o700); err != nil {
		t.Fatalf("write old run.sh: %v", err)
	}
	oldRev, err := StageAppRevision(home, "gc-app", stageOld)
	if err != nil {
		t.Fatalf("StageAppRevision old: %v", err)
	}

	if _, err := UpdateAppsLock(home, func(d map[string]any) error {
		d["apps"].(map[string]any)["gc-app"] = map[string]any{
			"api_version": 1, "kind": "script", "source": "official", "entrypoint": "run.sh",
			"revision": liveRev.Revision, "dir": liveRev.RelDir, "files": liveRev.Files,
		}
		return nil
	}); err != nil {
		t.Fatalf("UpdateAppsLock: %v", err)
	}

	// B1 protection: fresh unreferenced <rev16> (mtime < StageGraceTTL) must not be retired or deleted even when MinAge == 0.
	GCRevisions(home, GCOptions{MinAge: 0})
	if !pathExists(oldRev.AbsDir) {
		t.Fatalf("GCRevisions deleted fresh unreferenced revision %s with MinAge=0 (violates B1 StageGraceTTL)", oldRev.AbsDir)
	}
	retireOld := filepath.Join(filepath.Dir(oldRev.AbsDir), ".retire-"+oldRev.Revision)
	if pathExists(retireOld) {
		t.Fatalf("GCRevisions wrote retire marker for fresh revision %s (violates B1 StageGraceTTL)", retireOld)
	}

	// Plant a stale .retire-<liveRev> marker; GC must remove it for currently referenced revision.
	retireLive := filepath.Join(filepath.Dir(liveRev.AbsDir), ".retire-"+liveRev.Revision)
	if err := os.WriteFile(retireLive, nil, 0o600); err != nil {
		t.Fatalf("write stale live retire marker: %v", err)
	}

	// Age oldRev beyond StageGraceTTL (10m) so two-phase retirement applies.
	pastGrace := time.Now().Add(-15 * time.Minute)
	if err := os.Chtimes(oldRev.AbsDir, pastGrace, pastGrace); err != nil {
		t.Fatalf("chtimes oldRev: %v", err)
	}

	// Pass 1 with MinAge: 60s -> writes .retire-<oldRev> and keeps oldRev intact; clears stale .retire-<liveRev>.
	GCRevisions(home, GCOptions{MinAge: 60 * time.Second})
	if !pathExists(oldRev.AbsDir) {
		t.Fatalf("GCRevisions pass 1 deleted oldRev before MinAge elapsed")
	}
	if !pathExists(retireOld) {
		t.Fatalf("GCRevisions pass 1 did not create .retire-%s marker", oldRev.Revision)
	}
	if pathExists(retireLive) {
		t.Fatalf("GCRevisions did not remove stale .retire-%s marker for live revision", liveRev.Revision)
	}

	// Pass 2 before MinAge elapses -> still intact.
	GCRevisions(home, GCOptions{MinAge: 60 * time.Second})
	if !pathExists(oldRev.AbsDir) {
		t.Fatalf("GCRevisions deleted oldRev before MinAge elapsed on marker")
	}

	// Age retire marker past MinAge -> Pass 3 deletes oldRev and its retire marker.
	pastMinAge := time.Now().Add(-2 * time.Minute)
	if err := os.Chtimes(retireOld, pastMinAge, pastMinAge); err != nil {
		t.Fatalf("chtimes retireOld: %v", err)
	}
	GCRevisions(home, GCOptions{MinAge: 60 * time.Second})
	if pathExists(oldRev.AbsDir) {
		t.Fatalf("GCRevisions did not delete oldRev after MinAge elapsed")
	}
	if pathExists(retireOld) {
		t.Fatalf("GCRevisions left behind retire marker %s", retireOld)
	}
	if !pathExists(liveRev.AbsDir) {
		t.Fatalf("GCRevisions deleted live revision %s", liveRev.AbsDir)
	}
}

func TestGCRevisionsProtectsLegacyAppWithLivePreset(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	// Create legacy app dir containing a live preset under apps/bundle/presets/team.json.
	legacyAppDir := filepath.Join(home, "apps", "bundle")
	legacyPresetPath := filepath.Join(legacyAppDir, "presets", "team.json")
	if err := os.MkdirAll(filepath.Dir(legacyPresetPath), 0o700); err != nil {
		t.Fatalf("mkdir legacy preset: %v", err)
	}
	if err := os.WriteFile(legacyPresetPath, []byte(`{"version":4}`), 0o600); err != nil {
		t.Fatalf("write legacy preset: %v", err)
	}
	presetSHA, err := SHA256File(legacyPresetPath)
	if err != nil {
		t.Fatalf("sha legacy preset: %v", err)
	}
	pastGrace := time.Now().Add(-15 * time.Minute)
	if err := os.Chtimes(legacyAppDir, pastGrace, pastGrace); err != nil {
		t.Fatalf("chtimes legacyAppDir: %v", err)
	}

	// apps["bundle"] is absent (migrated/removed), while presets["bundle/team"] still points into apps/bundle/presets/team.json.
	if _, err := UpdateAppsLock(home, func(d map[string]any) error {
		d["presets"].(map[string]any)["bundle/team"] = map[string]any{
			"source": "bundle",
			"path":   "apps/bundle/presets/team.json",
			"sha256": presetSHA,
		}
		return nil
	}); err != nil {
		t.Fatalf("UpdateAppsLock: %v", err)
	}

	GCRevisions(home, GCOptions{MinAge: 0})
	if !pathExists(legacyPresetPath) {
		t.Fatalf("GCRevisions deleted legacy apps/bundle while live preset %s still resides under it (violates B6)", legacyPresetPath)
	}
	retireLegacy := filepath.Join(home, "apps", ".retire-bundle")
	if pathExists(retireLegacy) {
		t.Fatalf("GCRevisions wrote retire marker for legacy apps/bundle while live preset resides under it (violates B6)")
	}
}

func TestGCRevisionsUncommittedPathsImmediateDelete(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	stageDir, err := NewAppStageDir(home, "abort-app")
	if err != nil {
		t.Fatalf("NewAppStageDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stageDir, "run.sh"), []byte("#!/bin/sh\necho abort\n"), 0o700); err != nil {
		t.Fatalf("write run.sh: %v", err)
	}
	rev, err := StageAppRevision(home, "abort-app", stageDir)
	if err != nil {
		t.Fatalf("StageAppRevision: %v", err)
	}

	// Explicit UncommittedPaths lets an aborting writer delete its fresh uncommitted revision immediately.
	GCRevisions(home, GCOptions{
		MinAge:           60 * time.Second,
		UncommittedPaths: []string{rev.AbsDir},
	})
	if pathExists(rev.AbsDir) {
		t.Fatalf("GCRevisions did not immediately delete explicit UncommittedPaths entry %s", rev.AbsDir)
	}
}
