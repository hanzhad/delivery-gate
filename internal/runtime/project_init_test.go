package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestInitProjectCreatesConfigSyncsRulesAndRecordsKnown(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "dg-home")
	state := filepath.Join(base, "dg-state")
	projectDir := filepath.Join(base, "sample-repo")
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
	res, err := InitProject(context.Background(), projectDir, InitProjectOptions{Env: &env})
	if err != nil {
		t.Fatalf("InitProject failed: %v", err)
	}
	if !res.Created {
		t.Errorf("res.Created = false, want true")
	}
	if res.AlreadyInitialized {
		t.Errorf("res.AlreadyInitialized = true, want false")
	}
	if strings.TrimSpace(res.ProjectSlug) == "" {
		t.Errorf("res.ProjectSlug is empty, want non-empty")
	}

	cfgPath := filepath.Join(projectDir, ".delivery-gate", "config.json")
	rawCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read config.json: %v", err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(rawCfg, &cfg); err != nil {
		t.Fatalf("parse config.json: %v", err)
	}
	if ver, _ := cfg["version"].(float64); ver != 4 {
		t.Errorf("config.json version = %v, want 4", cfg["version"])
	}
	presets, ok := cfg["presets"].([]any)
	if !ok || len(presets) != 0 {
		t.Errorf("config.json presets = %#v, want empty array []", cfg["presets"])
	}
	apps, ok := cfg["apps"].(map[string]any)
	if !ok || len(apps) != 0 {
		t.Errorf("config.json apps = %#v, want empty object {}", cfg["apps"])
	}

	known, err := LoadKnownProjects(state)
	if err != nil {
		t.Fatalf("LoadKnownProjects: %v", err)
	}
	if len(known) != 1 {
		t.Fatalf("known-projects.json count = %d, want 1: %+v", len(known), known)
	}
	if known[0].ProjectSlug != res.ProjectSlug {
		t.Errorf("known[0].ProjectSlug = %q, want %q", known[0].ProjectSlug, res.ProjectSlug)
	}
	if _, err := os.Stat(KnownProjectsPath(state)); err != nil {
		t.Errorf("expected known-projects.json to exist: %v", err)
	}
}

func TestInitProjectIdempotentPreservesExistingConfig(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "dg-home")
	state := filepath.Join(base, "dg-state")
	projectDir := filepath.Join(base, "existing-repo")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })
	for _, d := range []string{home, state, filepath.Join(projectDir, ".delivery-gate")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	cfgPath := filepath.Join(projectDir, ".delivery-gate", "config.json")
	original := []byte("{\n  \"version\": 4,\n  \"presets\": [],\n  \"apps\": {\"custom-keep\": {\"enabled\": true}}\n}\n")
	if err := os.WriteFile(cfgPath, original, 0o600); err != nil {
		t.Fatalf("write existing config: %v", err)
	}

	env := ResolveRuntimeEnv(map[string]string{
		"DELIVERY_GATE_HOME": home,
		"PR_GATE_STATE_DIR":  state,
	})
	res, err := InitProject(context.Background(), projectDir, InitProjectOptions{Env: &env})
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
		t.Fatalf("read config after second init: %v", err)
	}
	if !bytes.Equal(after, original) {
		t.Errorf("existing config.json was modified:\ngot:  %q\nwant: %q", string(after), string(original))
	}
}

func TestInitProjectRejectsInvalidPaths(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "dg-home")
	state := filepath.Join(base, "dg-state")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })
	for _, d := range []string{home, state} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	env := ResolveRuntimeEnv(map[string]string{
		"DELIVERY_GATE_HOME": home,
		"PR_GATE_STATE_DIR":  state,
	})

	missingDir := filepath.Join(base, "does-not-exist")
	if _, err := InitProject(context.Background(), missingDir, InitProjectOptions{Env: &env}); err == nil {
		t.Errorf("InitProject accepted missing directory %q, want error", missingDir)
	}

	regularFile := filepath.Join(base, "file.txt")
	if err := os.WriteFile(regularFile, []byte("hello"), 0o600); err != nil {
		t.Fatalf("write regular file: %v", err)
	}
	if _, err := InitProject(context.Background(), regularFile, InitProjectOptions{Env: &env}); err == nil {
		t.Errorf("InitProject accepted regular file %q, want error", regularFile)
	}

	targetDir := filepath.Join(base, "real-dir")
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		t.Fatalf("mkdir targetDir: %v", err)
	}
	symlinkDir := filepath.Join(base, "link-dir")
	if err := os.Symlink(targetDir, symlinkDir); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}
	if _, err := InitProject(context.Background(), symlinkDir, InitProjectOptions{Env: &env}); err == nil {
		t.Errorf("InitProject accepted symlink directory %q, want error", symlinkDir)
	}
}

func TestRunCLIInitJSON(t *testing.T) {
	base := t.TempDir()
	home := filepath.Join(base, "dg-home")
	state := filepath.Join(base, "dg-state")
	projectDir := filepath.Join(base, "cli-repo")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })
	for _, d := range []string{home, state, projectDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	var out, errBuf bytes.Buffer
	ctx := &CLIContext{
		Stdin:  strings.NewReader(""),
		Stdout: &out,
		Stderr: &errBuf,
		Cwd:    base,
		Env: ResolveRuntimeEnv(map[string]string{
			"DELIVERY_GATE_HOME": home,
			"PR_GATE_STATE_DIR":  state,
		}),
	}
	code := RunCLI(ctx, []string{"init", projectDir, "--json"})
	if code != 0 {
		t.Fatalf("RunCLI init = exit %d, stdout=%q stderr=%q", code, out.String(), errBuf.String())
	}

	var payload map[string]any
	if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
		t.Fatalf("decode init json output %q: %v", out.String(), err)
	}
	if ok, _ := payload["ok"].(bool); !ok {
		t.Errorf("payload.ok = %#v, want true", payload["ok"])
	}
	if gotRoot, _ := payload["project_root"].(string); strings.TrimSpace(gotRoot) == "" {
		t.Errorf("payload.project_root is empty, want non-empty")
	}
	if gotSlug, _ := payload["project_slug"].(string); strings.TrimSpace(gotSlug) == "" {
		t.Errorf("payload.project_slug is empty, want non-empty")
	}
	if created, _ := payload["created"].(bool); !created {
		t.Errorf("payload.created = %#v, want true", payload["created"])
	}
}
