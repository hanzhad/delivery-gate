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

func TestSyncProjectRulesGitExcludeRegularAndWorktree(t *testing.T) {
	homeDir := t.TempDir()
	stateDir := filepath.Join(homeDir, "state")
	projRoot := t.TempDir()
	rulesDir := filepath.Join(projRoot, ".managed-rules")
	env := &RuntimeEnv{HomeDir: homeDir, StateDir: stateDir, AppsDir: filepath.Join(homeDir, "apps"), PresetsDir: filepath.Join(homeDir, "presets")}

	hcBytes, _ := json.Marshal(map[string]any{"rules_dir": rulesDir})
	if err := os.WriteFile(filepath.Join(homeDir, "config.json"), hcBytes, 0o600); err != nil {
		t.Fatalf("write home config: %v", err)
	}
	installTestApp(t, homeDir, "fg-app", []string{"forge"}, "# Forge Rules", "")
	writeTestProjectConfig(t, projRoot, "owner/repo", map[string]any{
		"fg": map[string]any{"app": "fg-app", "enabled": true},
	})

	// Regular .git/info/exclude relative path + idempotency.
	gitRunner := func(_ context.Context, _ string, _ ...string) (string, error) {
		return ".git/info/exclude\n", nil
	}
	res1, err := SyncProjectRules(context.Background(), projRoot, SyncRulesOptions{Env: env, GitRunner: gitRunner})
	if err != nil || len(res1.Excluded) != 1 || res1.ExcludeFile == "" {
		t.Fatalf("SyncProjectRules(1) = (%+v, %v)", res1, err)
	}
	res2, err := SyncProjectRules(context.Background(), projRoot, SyncRulesOptions{Env: env, GitRunner: gitRunner})
	if err != nil {
		t.Fatalf("SyncProjectRules(2): %v", err)
	}
	b, err := os.ReadFile(res2.ExcludeFile)
	if err != nil {
		t.Fatalf("read exclude: %v", err)
	}
	slug := ProjectSlug(projRoot, "owner/repo")
	expectedPat := ".managed-rules/" + slug + "/dg-fg-app.md"
	if strings.Count(string(b), expectedPat) != 1 {
		t.Errorf("expected exactly 1 occurrence of %q in exclude, got:\n%s", expectedPat, string(b))
	}

	// Worktree commondir absolute exclude path + harness exclude_paths.
	commonGit := t.TempDir()
	wtExclude := filepath.Join(commonGit, "info", "exclude")
	installTestApp(t, homeDir, "my-harness", []string{"harness"}, "", "")
	resWt, err := SyncProjectRules(context.Background(), projRoot, SyncRulesOptions{
		Env: env,
		HarnessSync: func(_ context.Context, _ string, _ HarnessSyncRequest) (map[string]any, error) {
			return map[string]any{
				"written":       []string{".agents/rules/dg-fg-app.md"},
				"exclude_paths": []string{".agents/rules/dg-fg-app.md"},
			}, nil
		},
		GitRunner: func(_ context.Context, _ string, _ ...string) (string, error) {
			return wtExclude + "\n", nil
		},
	})
	if err != nil || resWt.ExcludeFile != filepath.Clean(wtExclude) || len(resWt.Excluded) != 1 {
		t.Fatalf("worktree SyncProjectRules = (%+v, %v)", resWt, err)
	}
	wtBytes, err := os.ReadFile(wtExclude)
	if err != nil || !strings.Contains(string(wtBytes), ".agents/rules/dg-fg-app.md") {
		t.Errorf("worktree exclude missing pattern: (%q, %v)", string(wtBytes), err)
	}
}

func TestSyncKnownProjectsPrunesMissingAndPropagatesTamper(t *testing.T) {
	homeDir := t.TempDir()
	stateDir := filepath.Join(homeDir, "state")
	projRoot := t.TempDir()
	rulesDir := filepath.Join(homeDir, "rules")
	missingProj := filepath.Join(t.TempDir(), "deleted-repo")
	env := &RuntimeEnv{HomeDir: homeDir, StateDir: stateDir, AppsDir: filepath.Join(homeDir, "apps"), PresetsDir: filepath.Join(homeDir, "presets")}

	hcBytes, _ := json.Marshal(map[string]any{"rules_dir": rulesDir})
	if err := os.WriteFile(filepath.Join(homeDir, "config.json"), hcBytes, 0o600); err != nil {
		t.Fatalf("write home config: %v", err)
	}
	installTestApp(t, homeDir, "fg-app", []string{"forge"}, "# Forge", "")
	writeTestProjectConfig(t, projRoot, "owner/repo", map[string]any{
		"fg": map[string]any{"app": "fg-app", "enabled": true},
	})

	// Seed managed rule for missing project and record both projects.
	missingSlug := ProjectSlug(missingProj, "owner/gone")
	missingSlugDir := filepath.Join(rulesDir, missingSlug)
	if err := os.MkdirAll(missingSlugDir, 0o755); err != nil {
		t.Fatalf("mkdir missingSlugDir: %v", err)
	}
	staleMissingRule := filepath.Join(missingSlugDir, "dg-fg-app.md")
	if err := os.WriteFile(staleMissingRule, []byte(ManagedMarker("fg-app")+"\nstale\n"), 0o600); err != nil {
		t.Fatalf("write stale missing rule: %v", err)
	}
	if _, err := RecordKnownProject(stateDir, projRoot, "owner/repo"); err != nil {
		t.Fatalf("RecordKnownProject(valid): %v", err)
	}
	if _, err := RecordKnownProject(stateDir, missingProj, "owner/gone"); err != nil {
		t.Fatalf("RecordKnownProject(missing): %v", err)
	}

	noGit := func(_ context.Context, _ string, _ ...string) (string, error) { return "", errors.New("no git") }
	kpRes, err := SyncKnownProjects(context.Background(), SyncRulesOptions{Env: env, GitRunner: noGit})
	if err != nil || !kpRes.OK || len(kpRes.Synced) != 1 || len(kpRes.Pruned) != 1 {
		t.Fatalf("SyncKnownProjects = (%+v, %v)", kpRes, err)
	}
	if pathExists(staleMissingRule) {
		t.Errorf("expected stale rule for pruned project to be removed: %s", staleMissingRule)
	}
	remaining, err := LoadKnownProjects(stateDir)
	if err != nil || len(remaining) != 1 {
		t.Fatalf("expected 1 known project remaining, got (%+v, %v)", remaining, err)
	}

	// Tampering with an installed app propagates TAMPER_DETECTED instead of warning.
	if err := os.WriteFile(filepath.Join(homeDir, "apps", "fg-app", "AGENTS.md"), []byte("# TAMPERED"), 0o600); err != nil {
		t.Fatalf("tamper AGENTS.md: %v", err)
	}
	_, err = SyncKnownProjects(context.Background(), SyncRulesOptions{Env: env, GitRunner: noGit})
	var te *TrustError
	if !errors.As(err, &te) || te.Code != "TAMPER_DETECTED" {
		t.Fatalf("expected TAMPER_DETECTED from SyncKnownProjects, got %v", err)
	}
}
