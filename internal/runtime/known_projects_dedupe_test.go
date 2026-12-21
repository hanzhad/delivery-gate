package runtime

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProjectSlugNormalizesWindowsDriveLetterCase(t *testing.T) {
	upper := ProjectSlug(`C:\Users\user\IdeaProjects\delivery-gate`, "hanzhad/delivery-gate")
	lower := ProjectSlug(`c:\Users\user\IdeaProjects\delivery-gate`, "hanzhad/delivery-gate")
	if upper != lower {
		t.Fatalf("ProjectSlug drive-letter mismatch: upper=%q lower=%q", upper, lower)
	}
	wantPrefix := "hanzhad__delivery-gate--"
	if !strings.HasPrefix(upper, wantPrefix) || len(upper) != len(wantPrefix)+8 {
		t.Fatalf("unexpected ProjectSlug format: %q", upper)
	}

	upperSlash := ProjectSlug("C:/Users/user/IdeaProjects/delivery-gate", "hanzhad/delivery-gate")
	lowerSlash := ProjectSlug("c:/Users/user/IdeaProjects/delivery-gate", "hanzhad/delivery-gate")
	if upperSlash != lowerSlash {
		t.Fatalf("ProjectSlug forward-slash drive-letter mismatch: upper=%q lower=%q", upperSlash, lowerSlash)
	}
}

func TestLoadKnownProjectsDeduplicatesWindowsDriveLetterCase(t *testing.T) {
	stateDir := t.TempDir()
	kpPath := KnownProjectsPath(stateDir)
	if err := os.MkdirAll(filepath.Dir(kpPath), 0o700); err != nil {
		t.Fatalf("mkdir stateDir: %v", err)
	}

	seed := map[string]any{
		"schema": 1,
		"projects": map[string]KnownProject{
			`c:\Users\user\IdeaProjects\delivery-gate`: {
				ProjectRoot: `c:\Users\user\IdeaProjects\delivery-gate`,
				Repo:        "hanzhad/delivery-gate",
				ProjectSlug: "hanzhad__delivery-gate--11111111",
				UpdatedAt:   "2026-12-20T10:00:00Z",
			},
			`C:\Users\user\IdeaProjects\delivery-gate`: {
				ProjectRoot: `C:\Users\user\IdeaProjects\delivery-gate`,
				Repo:        "",
				ProjectSlug: "delivery-gate--22222222",
				UpdatedAt:   "2026-12-21T12:00:00Z",
			},
			`C:\Users\user\IdeaProjects\other-repo`: {
				ProjectRoot: `C:\Users\user\IdeaProjects\other-repo`,
				Repo:        "hanzhad/old-other",
				ProjectSlug: "hanzhad__old-other--33333333",
				UpdatedAt:   "2026-12-20T09:00:00Z",
			},
			`c:\Users\user\IdeaProjects\other-repo`: {
				ProjectRoot: `c:\Users\user\IdeaProjects\other-repo`,
				Repo:        "hanzhad/other-repo",
				ProjectSlug: "hanzhad__other-repo--44444444",
				UpdatedAt:   "2026-12-21T15:00:00Z",
			},
			"/workspaces/posix-repo": {
				ProjectRoot: "/workspaces/posix-repo",
				Repo:        "hanzhad/posix-repo",
				ProjectSlug: ProjectSlug("/workspaces/posix-repo", "hanzhad/posix-repo"),
				UpdatedAt:   "2026-12-21T11:00:00Z",
			},
		},
	}
	raw, err := json.Marshal(seed)
	if err != nil {
		t.Fatalf("marshal seed: %v", err)
	}
	if err := os.WriteFile(kpPath, raw, 0o600); err != nil {
		t.Fatalf("write known-projects.json: %v", err)
	}

	known, err := LoadKnownProjects(stateDir)
	if err != nil {
		t.Fatalf("LoadKnownProjects: %v", err)
	}
	if len(known) != 3 {
		t.Fatalf("LoadKnownProjects returned %d entries, want 3: %+v", len(known), known)
	}

	byRoot := make(map[string]KnownProject, len(known))
	for _, entry := range known {
		byRoot[entry.ProjectRoot] = entry
	}

	dgRoot := `C:\Users\user\IdeaProjects\delivery-gate`
	dg, ok := byRoot[dgRoot]
	if !ok {
		t.Fatalf("missing canonical entry %q in %+v", dgRoot, known)
	}
	if dg.UpdatedAt != "2026-12-21T12:00:00Z" {
		t.Errorf("delivery-gate UpdatedAt = %q, want latest %q", dg.UpdatedAt, "2026-12-21T12:00:00Z")
	}
	if dg.Repo != "hanzhad/delivery-gate" {
		t.Errorf("delivery-gate Repo = %q, want non-empty %q", dg.Repo, "hanzhad/delivery-gate")
	}
	wantDGSlug := ProjectSlug(dgRoot, "hanzhad/delivery-gate")
	if dg.ProjectSlug != wantDGSlug {
		t.Errorf("delivery-gate ProjectSlug = %q, want %q", dg.ProjectSlug, wantDGSlug)
	}

	otherRoot := `C:\Users\user\IdeaProjects\other-repo`
	other, ok := byRoot[otherRoot]
	if !ok {
		t.Fatalf("missing canonical entry %q in %+v", otherRoot, known)
	}
	if other.UpdatedAt != "2026-12-21T15:00:00Z" {
		t.Errorf("other-repo UpdatedAt = %q, want latest %q", other.UpdatedAt, "2026-12-21T15:00:00Z")
	}
	if other.Repo != "hanzhad/other-repo" {
		t.Errorf("other-repo Repo = %q, want %q", other.Repo, "hanzhad/other-repo")
	}
	wantOtherSlug := ProjectSlug(otherRoot, "hanzhad/other-repo")
	if other.ProjectSlug != wantOtherSlug {
		t.Errorf("other-repo ProjectSlug = %q, want %q", other.ProjectSlug, wantOtherSlug)
	}

	if _, ok := byRoot["/workspaces/posix-repo"]; !ok {
		t.Errorf("missing POSIX entry /workspaces/posix-repo in %+v", known)
	}
}

func TestRecordKnownProjectDeduplicatesLowercaseDriveEntry(t *testing.T) {
	stateDir := t.TempDir()
	kpPath := KnownProjectsPath(stateDir)
	if err := os.MkdirAll(filepath.Dir(kpPath), 0o700); err != nil {
		t.Fatalf("mkdir stateDir: %v", err)
	}

	lowerRoot := `c:\Users\user\IdeaProjects\delivery-gate`
	upperRoot := `C:\Users\user\IdeaProjects\delivery-gate`
	seed := map[string]any{
		"schema": 1,
		"projects": map[string]KnownProject{
			lowerRoot: {
				ProjectRoot: lowerRoot,
				Repo:        "hanzhad/delivery-gate",
				ProjectSlug: "hanzhad__delivery-gate--deadbeef",
				UpdatedAt:   "2026-12-20T08:00:00Z",
			},
		},
	}
	raw, err := json.Marshal(seed)
	if err != nil {
		t.Fatalf("marshal seed: %v", err)
	}
	if err := os.WriteFile(kpPath, raw, 0o600); err != nil {
		t.Fatalf("write known-projects.json: %v", err)
	}

	readRawProjects := func(t *testing.T) map[string]KnownProject {
		t.Helper()
		b, err := os.ReadFile(kpPath)
		if err != nil {
			t.Fatalf("read known-projects.json: %v", err)
		}
		var payload struct {
			Projects map[string]KnownProject `json:"projects"`
		}
		if err := json.Unmarshal(b, &payload); err != nil {
			t.Fatalf("unmarshal known-projects.json: %v", err)
		}
		return payload.Projects
	}

	if _, err := RecordKnownProject(stateDir, upperRoot, "hanzhad/delivery-gate"); err != nil {
		t.Fatalf("RecordKnownProject(upper): %v", err)
	}
	projects := readRawProjects(t)
	if len(projects) != 1 {
		t.Fatalf("after uppercase record, known-projects.json has %d keys, want 1: %+v", len(projects), projects)
	}
	got, ok := projects[upperRoot]
	if !ok {
		t.Fatalf("expected canonical key %q in %+v", upperRoot, projects)
	}
	if got.ProjectRoot != upperRoot || got.Repo != "hanzhad/delivery-gate" {
		t.Errorf("unexpected recorded entry: %+v", got)
	}
	if wantSlug := ProjectSlug(upperRoot, "hanzhad/delivery-gate"); got.ProjectSlug != wantSlug {
		t.Errorf("recorded ProjectSlug = %q, want %q", got.ProjectSlug, wantSlug)
	}

	if _, err := RecordKnownProject(stateDir, lowerRoot, "hanzhad/delivery-gate"); err != nil {
		t.Fatalf("RecordKnownProject(lower): %v", err)
	}
	projects = readRawProjects(t)
	if len(projects) != 1 {
		t.Fatalf("after lowercase record, known-projects.json has %d keys, want 1: %+v", len(projects), projects)
	}
	if _, ok := projects[upperRoot]; !ok {
		t.Fatalf("expected canonical key %q after lowercase record, got %+v", upperRoot, projects)
	}
	known, err := LoadKnownProjects(stateDir)
	if err != nil || len(known) != 1 || known[0].ProjectRoot != upperRoot {
		t.Fatalf("LoadKnownProjects = (%+v, %v), want 1 canonical entry %q", known, err, upperRoot)
	}
}
