package runtime

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestStageAppRevisionSymlinkCleansUpStageDir(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	stageDir, err := NewAppStageDir(home, "sym-app")
	if err != nil {
		t.Fatalf("NewAppStageDir: %v", err)
	}
	target := filepath.Join(t.TempDir(), "outside.txt")
	if err := os.WriteFile(target, []byte("x"), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	if err := os.Symlink(target, filepath.Join(stageDir, "link.txt")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	if _, err := StageAppRevision(home, "sym-app", stageDir); err == nil {
		t.Fatalf("StageAppRevision accepted symlink, want TAMPER_DETECTED")
	}
	if pathExists(stageDir) {
		t.Fatalf("StageAppRevision left behind failed stage dir %s", stageDir)
	}
}

func TestGCRevisionsRemovesOrphanedStageDirPastGraceTTL(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	parent := filepath.Join(home, "revs", "apps", "orphan-app")
	oldStage := filepath.Join(parent, ".stage-old")
	freshStage := filepath.Join(parent, ".stage-fresh")
	if err := os.MkdirAll(oldStage, 0o700); err != nil {
		t.Fatalf("mkdir oldStage: %v", err)
	}
	if err := os.MkdirAll(freshStage, 0o700); err != nil {
		t.Fatalf("mkdir freshStage: %v", err)
	}
	pastGrace := time.Now().Add(-15 * time.Minute)
	if err := os.Chtimes(oldStage, pastGrace, pastGrace); err != nil {
		t.Fatalf("chtimes oldStage: %v", err)
	}

	GCRevisions(home, GCOptions{MinAge: 0})
	if pathExists(oldStage) {
		t.Fatalf("GCRevisions did not remove orphaned %s past StageGraceTTL", oldStage)
	}
	if !pathExists(freshStage) {
		t.Fatalf("GCRevisions removed fresh %s within StageGraceTTL", freshStage)
	}
}
