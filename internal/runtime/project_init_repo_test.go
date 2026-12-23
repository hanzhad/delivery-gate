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

	"github.com/hanzhad/delivery-gate/internal/core"
)

func newInitRepoTestDirs(t *testing.T, dirName string) (string, string, RuntimeEnv) {
	t.Helper()
	base := t.TempDir()
	home := filepath.Join(base, "dg-home")
	state := filepath.Join(base, "dg-state")
	projectDir := filepath.Join(base, dirName)
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })
	for _, d := range []string{home, state, projectDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	env := ResolveRuntimeEnv(map[string]string{
		"DELIVERY_GATE_HOME": home,
		"PR_GATE_STATE_DIR":  state,
	})
	return projectDir, filepath.Join(projectDir, ".delivery-gate", "config.json"), env
}

func assertNoRepoWarnings(t *testing.T, warnings []string) {
	t.Helper()
	for _, w := range warnings {
		if strings.Contains(strings.ToLower(w), "repo") {
			t.Errorf("unexpected repo warning in res.Sync.Warnings: %q (all warnings: %v)", w, warnings)
		}
	}
}

func readConfigRepoField(t *testing.T, cfgPath string) string {
	t.Helper()
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read %s: %v", cfgPath, err)
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatalf("unmarshal %s (%q): %v", cfgPath, string(data), err)
	}
	repo, _ := raw["repo"].(string)
	return repo
}

func fakeGitRemoteRunner(remoteURL string, remoteErr error) GitOutputRunner {
	return func(_ context.Context, _ string, args ...string) (string, error) {
		if len(args) > 0 && (args[0] == "remote" || args[0] == "config") {
			if remoteErr != nil {
				return "", remoteErr
			}
			return remoteURL + "\n", nil
		}
		return "", errors.New("not a git repository")
	}
}

func TestInitProjectRepoFromHTTPSRemote(t *testing.T) {
	projectDir, cfgPath, env := newInitRepoTestDirs(t, "widget")
	res, err := InitProject(context.Background(), projectDir, InitProjectOptions{
		Env:       &env,
		GitRunner: fakeGitRemoteRunner("https://github.com/acme/widget.git", nil),
	})
	if err != nil {
		t.Fatalf("InitProject failed: %v", err)
	}
	if !res.OK || !res.Created {
		t.Fatalf("InitProject ok=%v created=%v, want true, true", res.OK, res.Created)
	}
	if got := readConfigRepoField(t, cfgPath); got != "acme/widget" {
		t.Errorf("config.json repo = %q, want %q", got, "acme/widget")
	}
	cfg, err := core.LoadConfig(projectDir, core.ParseOptions{})
	if err != nil {
		t.Fatalf("core.LoadConfig failed: %v", err)
	}
	if cfg.Repo != "acme/widget" {
		t.Errorf("loaded cfg.Repo = %q, want %q", cfg.Repo, "acme/widget")
	}
	assertNoRepoWarnings(t, res.Sync.Warnings)
}

func TestInitProjectRepoFromSSHRemote(t *testing.T) {
	projectDir, cfgPath, env := newInitRepoTestDirs(t, "widget")
	res, err := InitProject(context.Background(), projectDir, InitProjectOptions{
		Env:       &env,
		GitRunner: fakeGitRemoteRunner("git@github.com:acme/widget.git", nil),
	})
	if err != nil {
		t.Fatalf("InitProject failed: %v", err)
	}
	if !res.OK || !res.Created {
		t.Fatalf("InitProject ok=%v created=%v, want true, true", res.OK, res.Created)
	}
	if got := readConfigRepoField(t, cfgPath); got != "acme/widget" {
		t.Errorf("config.json repo = %q, want %q", got, "acme/widget")
	}
	cfg, err := core.LoadConfig(projectDir, core.ParseOptions{})
	if err != nil {
		t.Fatalf("core.LoadConfig failed: %v", err)
	}
	if cfg.Repo != "acme/widget" {
		t.Errorf("loaded cfg.Repo = %q, want %q", cfg.Repo, "acme/widget")
	}
	assertNoRepoWarnings(t, res.Sync.Warnings)
}

func TestInitProjectRepoFallbackNonGitFolder(t *testing.T) {
	projectDir, cfgPath, env := newInitRepoTestDirs(t, "my-app")
	res, err := InitProject(context.Background(), projectDir, InitProjectOptions{
		Env:       &env,
		GitRunner: fakeGitRemoteRunner("", errors.New("fatal: not a git repository")),
	})
	if err != nil {
		t.Fatalf("InitProject failed: %v", err)
	}
	if !res.OK || !res.Created {
		t.Fatalf("InitProject ok=%v created=%v, want true, true", res.OK, res.Created)
	}
	wantRepo := "local/my-app"
	if got := readConfigRepoField(t, cfgPath); got != wantRepo {
		t.Errorf("config.json repo = %q, want %q", got, wantRepo)
	}
	cfg, err := core.LoadConfig(projectDir, core.ParseOptions{})
	if err != nil {
		t.Fatalf("core.LoadConfig failed: %v", err)
	}
	if cfg.Repo != wantRepo {
		t.Errorf("loaded cfg.Repo = %q, want %q", cfg.Repo, wantRepo)
	}
	assertNoRepoWarnings(t, res.Sync.Warnings)
}

func TestInitProjectPreservesExistingConfigWithRepo(t *testing.T) {
	projectDir, cfgPath, env := newInitRepoTestDirs(t, "existing-app")
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		t.Fatalf("mkdir .delivery-gate: %v", err)
	}
	original := []byte("{\n  \"version\": 4,\n  \"repo\": \"custom/existing\",\n  \"presets\": [],\n  \"apps\": {}\n}\n")
	if err := os.WriteFile(cfgPath, original, 0o600); err != nil {
		t.Fatalf("write existing config: %v", err)
	}

	res, err := InitProject(context.Background(), projectDir, InitProjectOptions{
		Env:       &env,
		GitRunner: fakeGitRemoteRunner("https://github.com/acme/widget.git", nil),
	})
	if err != nil {
		t.Fatalf("InitProject on existing config failed: %v", err)
	}
	if res.Created {
		t.Errorf("res.Created = true, want false")
	}
	if !res.AlreadyInitialized {
		t.Errorf("res.AlreadyInitialized = false, want true")
	}
	after, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read config after init: %v", err)
	}
	if !bytes.Equal(after, original) {
		t.Errorf("existing config.json was modified:\ngot:  %q\nwant: %q", string(after), string(original))
	}
}

func TestInitProjectRepoDotDotFolderAndRemote(t *testing.T) {
	t.Run("dot-dot folder name", func(t *testing.T) {
		projectDir, cfgPath, env := newInitRepoTestDirs(t, "my..app")
		res, err := InitProject(context.Background(), projectDir, InitProjectOptions{
			Env:       &env,
			GitRunner: fakeGitRemoteRunner("", errors.New("fatal: not a git repository")),
		})
		if err != nil {
			t.Fatalf("InitProject failed: %v", err)
		}
		if !res.OK || !res.Created {
			t.Fatalf("InitProject ok=%v created=%v, want true, true", res.OK, res.Created)
		}
		wantRepo := "local/my.app"
		if got := readConfigRepoField(t, cfgPath); got != wantRepo {
			t.Errorf("config.json repo = %q, want %q", got, wantRepo)
		}
		cfg, err := core.LoadConfig(projectDir, core.ParseOptions{})
		if err != nil {
			t.Fatalf("core.LoadConfig failed: %v", err)
		}
		if cfg.Repo != wantRepo {
			t.Errorf("loaded cfg.Repo = %q, want %q", cfg.Repo, wantRepo)
		}
		assertNoRepoWarnings(t, res.Sync.Warnings)
	})

	t.Run("dot-dot remote segment", func(t *testing.T) {
		projectDir, cfgPath, env := newInitRepoTestDirs(t, "safe-app")
		res, err := InitProject(context.Background(), projectDir, InitProjectOptions{
			Env:       &env,
			GitRunner: fakeGitRemoteRunner("https://github.com/acme/my..repo.git", nil),
		})
		if err != nil {
			t.Fatalf("InitProject failed: %v", err)
		}
		if !res.OK || !res.Created {
			t.Fatalf("InitProject ok=%v created=%v, want true, true", res.OK, res.Created)
		}
		wantRepo := "local/safe-app"
		if got := readConfigRepoField(t, cfgPath); got != wantRepo {
			t.Errorf("config.json repo = %q, want %q", got, wantRepo)
		}
		cfg, err := core.LoadConfig(projectDir, core.ParseOptions{})
		if err != nil {
			t.Fatalf("core.LoadConfig failed: %v", err)
		}
		if cfg.Repo != wantRepo {
			t.Errorf("loaded cfg.Repo = %q, want %q", cfg.Repo, wantRepo)
		}
		assertNoRepoWarnings(t, res.Sync.Warnings)
	})
}
