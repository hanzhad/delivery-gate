package runtime

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

func TestRemoveKnownProjectBySlug(t *testing.T) {
	stateDir := t.TempDir()
	projA := filepath.Join(t.TempDir(), "alpha")
	projB := filepath.Join(t.TempDir(), "beta")

	if _, err := RecordKnownProject(stateDir, projA, "acme/alpha"); err != nil {
		t.Fatalf("RecordKnownProject(alpha): %v", err)
	}
	if _, err := RecordKnownProject(stateDir, projB, "acme/beta"); err != nil {
		t.Fatalf("RecordKnownProject(beta): %v", err)
	}

	canonA := canonicalProjectRoot(projA)
	canonB := canonicalProjectRoot(projB)
	slugA := ProjectSlug(canonA, "acme/alpha")

	entry, removed, err := RemoveKnownProject(stateDir, slugA)
	if err != nil {
		t.Fatalf("RemoveKnownProject(%q): %v", slugA, err)
	}
	if !removed {
		t.Fatalf("RemoveKnownProject(%q) removed = false, want true", slugA)
	}
	if entry.ProjectSlug != slugA {
		t.Errorf("entry.ProjectSlug = %q, want %q", entry.ProjectSlug, slugA)
	}
	if entry.Repo != "acme/alpha" {
		t.Errorf("entry.Repo = %q, want %q", entry.Repo, "acme/alpha")
	}
	if entry.ProjectRoot != canonA {
		t.Errorf("entry.ProjectRoot = %q, want %q", entry.ProjectRoot, canonA)
	}

	remaining, err := LoadKnownProjects(stateDir)
	if err != nil {
		t.Fatalf("LoadKnownProjects: %v", err)
	}
	if len(remaining) != 1 || remaining[0].ProjectRoot != canonB {
		t.Fatalf("remaining = %+v, want only %q", remaining, canonB)
	}

	raw, err := os.ReadFile(KnownProjectsPath(stateDir))
	if err != nil {
		t.Fatalf("read known-projects.json: %v", err)
	}
	var payload struct {
		Projects map[string]KnownProject `json:"projects"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("unmarshal known-projects.json: %v", err)
	}
	if _, ok := payload.Projects[canonA]; ok {
		t.Errorf("known-projects.json still contains removed project %q", canonA)
	}
	if _, ok := payload.Projects[canonB]; !ok {
		t.Errorf("known-projects.json missing retained project %q", canonB)
	}
}

func TestRemoveKnownProjectByCanonicalRoot(t *testing.T) {
	stateDir := t.TempDir()
	projA := filepath.Join(t.TempDir(), "alpha")
	projB := filepath.Join(t.TempDir(), "beta")

	if _, err := RecordKnownProject(stateDir, projA, "acme/alpha"); err != nil {
		t.Fatalf("RecordKnownProject(alpha): %v", err)
	}
	if _, err := RecordKnownProject(stateDir, projB, "acme/beta"); err != nil {
		t.Fatalf("RecordKnownProject(beta): %v", err)
	}

	canonA := canonicalProjectRoot(projA)
	canonB := canonicalProjectRoot(projB)
	targetRoot := filepath.Join(projA, "nested", "..")

	entry, removed, err := RemoveKnownProject(stateDir, targetRoot)
	if err != nil {
		t.Fatalf("RemoveKnownProject(%q): %v", targetRoot, err)
	}
	if !removed {
		t.Fatalf("RemoveKnownProject(%q) removed = false, want true", targetRoot)
	}
	if entry.ProjectRoot != canonA {
		t.Errorf("entry.ProjectRoot = %q, want %q", entry.ProjectRoot, canonA)
	}

	remaining, err := LoadKnownProjects(stateDir)
	if err != nil {
		t.Fatalf("LoadKnownProjects: %v", err)
	}
	if len(remaining) != 1 || remaining[0].ProjectRoot != canonB {
		t.Fatalf("remaining = %+v, want only %q", remaining, canonB)
	}
}

func TestRemoveKnownProjectAbsentReturnsFalse(t *testing.T) {
	stateDir := t.TempDir()
	projA := filepath.Join(t.TempDir(), "alpha")

	if _, err := RecordKnownProject(stateDir, projA, "acme/alpha"); err != nil {
		t.Fatalf("RecordKnownProject(alpha): %v", err)
	}

	entry, removed, err := RemoveKnownProject(stateDir, "missing-slug-0000")
	if err != nil {
		t.Fatalf("RemoveKnownProject(absent): %v", err)
	}
	if removed {
		t.Fatalf("RemoveKnownProject(absent) removed = true, want false")
	}
	if entry != (KnownProject{}) {
		t.Errorf("RemoveKnownProject(absent) entry = %+v, want zero KnownProject", entry)
	}

	remaining, err := LoadKnownProjects(stateDir)
	if err != nil {
		t.Fatalf("LoadKnownProjects: %v", err)
	}
	if len(remaining) != 1 {
		t.Fatalf("LoadKnownProjects len = %d, want 1", len(remaining))
	}
}

func TestPruneMissingKnownProjects(t *testing.T) {
	stateDir := t.TempDir()
	base := t.TempDir()

	validA := filepath.Join(base, "a-valid")
	validB := filepath.Join(base, "b-valid")
	missingCfg := filepath.Join(base, "c-missing-cfg")
	missingDir := filepath.Join(base, "d-missing-dir")

	for _, dir := range []string{validA, validB} {
		cfgPath := filepath.Join(dir, ".delivery-gate", "config.json")
		if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
		if err := os.WriteFile(cfgPath, []byte(`{"version":4,"repo":"acme/ok","presets":[],"apps":{}}`), 0o600); err != nil {
			t.Fatalf("write config %s: %v", dir, err)
		}
	}
	if err := os.MkdirAll(missingCfg, 0o700); err != nil {
		t.Fatalf("mkdir missingCfg: %v", err)
	}

	for _, item := range []struct {
		dir  string
		repo string
	}{
		{missingDir, "acme/d"},
		{validB, "acme/b"},
		{missingCfg, "acme/c"},
		{validA, "acme/a"},
	} {
		if _, err := RecordKnownProject(stateDir, item.dir, item.repo); err != nil {
			t.Fatalf("RecordKnownProject(%s): %v", item.dir, err)
		}
	}

	remaining, pruned, err := PruneMissingKnownProjects(stateDir)
	if err != nil {
		t.Fatalf("PruneMissingKnownProjects: %v", err)
	}

	wantRemaining := []string{canonicalProjectRoot(validA), canonicalProjectRoot(validB)}
	wantPruned := []string{canonicalProjectRoot(missingCfg), canonicalProjectRoot(missingDir)}
	sort.Strings(wantRemaining)
	sort.Strings(wantPruned)

	if len(remaining) != len(wantRemaining) {
		t.Fatalf("remaining len = %d, want %d (%+v)", len(remaining), len(wantRemaining), remaining)
	}
	for i, want := range wantRemaining {
		if remaining[i].ProjectRoot != want {
			t.Errorf("remaining[%d].ProjectRoot = %q, want %q", i, remaining[i].ProjectRoot, want)
		}
	}

	if len(pruned) != len(wantPruned) {
		t.Fatalf("pruned len = %d, want %d (%+v)", len(pruned), len(wantPruned), pruned)
	}
	for i, want := range wantPruned {
		if pruned[i].ProjectRoot != want {
			t.Errorf("pruned[%d].ProjectRoot = %q, want %q", i, pruned[i].ProjectRoot, want)
		}
	}

	loaded, err := LoadKnownProjects(stateDir)
	if err != nil {
		t.Fatalf("LoadKnownProjects: %v", err)
	}
	if len(loaded) != len(wantRemaining) {
		t.Fatalf("persisted known-projects len = %d, want %d", len(loaded), len(wantRemaining))
	}
	for i, want := range wantRemaining {
		if loaded[i].ProjectRoot != want {
			t.Errorf("persisted[%d].ProjectRoot = %q, want %q", i, loaded[i].ProjectRoot, want)
		}
	}

	remaining2, pruned2, err := PruneMissingKnownProjects(stateDir)
	if err != nil {
		t.Fatalf("second PruneMissingKnownProjects: %v", err)
	}
	if len(remaining2) != len(wantRemaining) || len(pruned2) != 0 {
		t.Errorf("second prune = (remaining=%d, pruned=%d), want (%d, 0)", len(remaining2), len(pruned2), len(wantRemaining))
	}
}
