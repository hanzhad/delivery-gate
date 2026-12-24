package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/hanzhad/delivery-gate/internal/core"
)

func registerTestLocalApp(t *testing.T, homeDir, name string, provides []string) {
	t.Helper()
	srcDir := filepath.Join(t.TempDir(), name)
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", srcDir, err)
	}
	manifest := map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        name,
		"version":     "1.0.0",
		"provides":    provides,
		"command":     []string{"true"},
		"scopes":      []string{"project", "global"},
	}
	if slices.Contains(provides, "harness") {
		manifest["harness"] = map[string]any{
			"capabilities": []string{"global_rules_sync"},
		}
	}
	mb, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatalf("marshal manifest %s: %v", name, err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "app.json"), mb, 0o600); err != nil {
		t.Fatalf("write app.json %s: %v", name, err)
	}
	if _, err := RegisterLocalApp(homeDir, srcDir, RegisterLocalAppOptions{
		Name:         name,
		ConfirmOwner: true,
	}); err != nil {
		t.Fatalf("RegisterLocalApp(%s): %v", name, err)
	}
}

func readJSONFileMap(t *testing.T, path string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var out map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("unmarshal %s: %v", path, err)
	}
	return out
}

func writeJSONFile(t *testing.T, path string, data map[string]any) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	b, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		t.Fatalf("marshal %s: %v", path, err)
	}
	if err := os.WriteFile(path, append(b, '\n'), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestCleanupRemovedAppFromConfigsGlobalAndProjects(t *testing.T) {
	tmp := t.TempDir()
	t.Cleanup(func() { _ = ClearReadonlyTree(tmp) })
	homeDir := filepath.Join(tmp, "dg-home")
	stateDir := filepath.Join(tmp, "dg-state")
	repoProj := filepath.Join(tmp, "repo-proj")
	wsProj := filepath.Join(tmp, "ws-proj")
	env := RuntimeEnv{
		HomeDir:    homeDir,
		StateDir:   stateDir,
		AppsDir:    filepath.Join(homeDir, "apps"),
		PresetsDir: filepath.Join(homeDir, "presets"),
	}

	registerTestLocalApp(t, homeDir, "target-app", []string{"guard", "harness"})
	registerTestLocalApp(t, homeDir, "keep-app", []string{"guard"})
	registerTestLocalApp(t, homeDir, "target-harness", []string{"harness"})

	globalCfgPath := filepath.Join(homeDir, "config.json")
	writeJSONFile(t, globalCfgPath, map[string]any{
		"version":   4,
		"harnesses": []any{"target-app", "target-harness"},
		"apps": map[string]any{
			"target-app":   map[string]any{"enabled": true},
			"target-alias": map[string]any{"app": "target-app", "enabled": true},
			"keep-app":     map[string]any{"enabled": true},
		},
	})

	repoCfgPath := filepath.Join(repoProj, ".delivery-gate", "config.json")
	writeJSONFile(t, repoCfgPath, map[string]any{
		"version":        4,
		"kind":           "repo",
		"repo":           "acme/repo-one",
		"default_branch": "main",
		"apps": map[string]any{
			"target-app": map[string]any{"enabled": true},
			"proj-alias": map[string]any{"app": "target-app", "enabled": true},
			"keep-app":   map[string]any{"enabled": true},
		},
	})

	wsCfgPath := filepath.Join(wsProj, ".delivery-gate", "config.json")
	writeJSONFile(t, wsCfgPath, map[string]any{
		"version": 4,
		"kind":    "workspace",
		"apps": map[string]any{
			"keep-app": map[string]any{"enabled": true},
		},
		"repos": map[string]any{
			"services/api": map[string]any{
				"repo": "acme/api",
				"apps": map[string]any{
					"target-app": map[string]any{"enabled": true},
					"ws-alias":   map[string]any{"app": "target-app", "enabled": true},
					"keep-app":   map[string]any{"enabled": true},
				},
			},
		},
	})

	if _, err := RecordKnownProject(stateDir, repoProj, "acme/repo-one"); err != nil {
		t.Fatalf("RecordKnownProject(repoProj): %v", err)
	}
	if _, err := RecordKnownProject(stateDir, wsProj, "acme/ws-one"); err != nil {
		t.Fatalf("RecordKnownProject(wsProj): %v", err)
	}
	repoSlug := ProjectSlug(canonicalProjectRoot(repoProj), "acme/repo-one")
	wsSlug := ProjectSlug(canonicalProjectRoot(wsProj), "acme/ws-one")

	if _, err := RemoveApp(homeDir, "target-app", true); err != nil {
		t.Fatalf("RemoveApp(target-app): %v", err)
	}

	res := CleanupRemovedAppFromConfigs(context.Background(), env, "target-app", nil)
	if !res.CleanedGlobal {
		t.Errorf("CleanedGlobal = false, want true")
	}
	if !slices.Contains(res.CleanedProjects, repoSlug) {
		t.Errorf("CleanedProjects = %v, missing repo slug %q", res.CleanedProjects, repoSlug)
	}
	if !slices.Contains(res.CleanedProjects, wsSlug) {
		t.Errorf("CleanedProjects = %v, missing workspace slug %q", res.CleanedProjects, wsSlug)
	}
	if len(res.Warnings) != 0 {
		t.Errorf("Warnings = %v, want empty", res.Warnings)
	}

	// Verify global config pruned both direct and aliased app entries and harnesses entry.
	rawGlobal := readJSONFileMap(t, globalCfgPath)
	gApps, _ := rawGlobal["apps"].(map[string]any)
	if _, ok := gApps["target-app"]; ok {
		t.Errorf("global apps still contains target-app: %#v", gApps)
	}
	if _, ok := gApps["target-alias"]; ok {
		t.Errorf("global apps still contains target-alias: %#v", gApps)
	}
	if _, ok := gApps["keep-app"]; !ok {
		t.Errorf("global apps lost keep-app: %#v", gApps)
	}
	rawHarnesses, _ := rawGlobal["harnesses"].([]any)
	harnesses := make([]string, 0, len(rawHarnesses))
	for _, h := range rawHarnesses {
		if s, ok := h.(string); ok {
			harnesses = append(harnesses, s)
		}
	}
	if slices.Contains(harnesses, "target-app") {
		t.Errorf("global harnesses still contains target-app: %v", harnesses)
	}
	if !slices.Contains(harnesses, "target-harness") {
		t.Errorf("global harnesses lost target-harness: %v", harnesses)
	}

	// Verify repo project config pruned both direct and aliased entries.
	rawRepo := readJSONFileMap(t, repoCfgPath)
	rApps, _ := rawRepo["apps"].(map[string]any)
	if _, ok := rApps["target-app"]; ok {
		t.Errorf("repo apps still contains target-app: %#v", rApps)
	}
	if _, ok := rApps["proj-alias"]; ok {
		t.Errorf("repo apps still contains proj-alias: %#v", rApps)
	}
	if _, ok := rApps["keep-app"]; !ok {
		t.Errorf("repo apps lost keep-app: %#v", rApps)
	}

	// Verify workspace v4 repos.<path>.apps pruned both direct and aliased entries.
	rawWS := readJSONFileMap(t, wsCfgPath)
	wsRepos, _ := rawWS["repos"].(map[string]any)
	svc, _ := wsRepos["services/api"].(map[string]any)
	svcApps, _ := svc["apps"].(map[string]any)
	if _, ok := svcApps["target-app"]; ok {
		t.Errorf("workspace repos[services/api].apps still contains target-app: %#v", svcApps)
	}
	if _, ok := svcApps["ws-alias"]; ok {
		t.Errorf("workspace repos[services/api].apps still contains ws-alias: %#v", svcApps)
	}
	if _, ok := svcApps["keep-app"]; !ok {
		t.Errorf("workspace repos[services/api].apps lost keep-app: %#v", svcApps)
	}

	// Verify global and project configs load cleanly without missing:target-app errors.
	lockData, err := ReadAppsLock(homeDir)
	if err != nil {
		t.Fatalf("ReadAppsLock: %v", err)
	}
	hc, err := LoadHomeConfig(homeDir)
	if err != nil {
		t.Fatalf("LoadHomeConfig after cleanup: %v", err)
	}
	if _, err := parseGlobalWithLock(homeDir, hc, lockData); err != nil {
		t.Fatalf("parseGlobalWithLock after cleanup: %v", err)
	}
	parseOpts := core.ParseOptions{
		AppManifestLoader: func(appName string) (map[string]any, error) {
			return LoadVerifiedAppManifest(homeDir, appName, lockData)
		},
	}
	if _, err := core.LoadConfig(repoProj, parseOpts); err != nil {
		t.Fatalf("core.LoadConfig(repoProj) after cleanup: %v", err)
	}
	if _, err := core.LoadConfig(wsProj, parseOpts); err != nil {
		t.Fatalf("core.LoadConfig(wsProj) after cleanup: %v", err)
	}
}

func TestCleanupRemovedAppFromConfigsFallbackOnUnrelatedMissingApp(t *testing.T) {
	tmp := t.TempDir()
	t.Cleanup(func() { _ = ClearReadonlyTree(tmp) })
	homeDir := filepath.Join(tmp, "dg-home")
	stateDir := filepath.Join(tmp, "dg-state")
	env := RuntimeEnv{
		HomeDir:    homeDir,
		StateDir:   stateDir,
		AppsDir:    filepath.Join(homeDir, "apps"),
		PresetsDir: filepath.Join(homeDir, "presets"),
	}

	registerTestLocalApp(t, homeDir, "target-app", []string{"guard"})
	registerTestLocalApp(t, homeDir, "keep-app", []string{"guard"})

	globalCfgPath := filepath.Join(homeDir, "config.json")
	writeJSONFile(t, globalCfgPath, map[string]any{
		"version": 4,
		"apps": map[string]any{
			"target-app":        map[string]any{"enabled": true},
			"keep-app":          map[string]any{"enabled": true},
			"unrelated-missing": map[string]any{"enabled": true},
		},
	})

	if _, err := RemoveApp(homeDir, "target-app", true); err != nil {
		t.Fatalf("RemoveApp(target-app): %v", err)
	}

	res := CleanupRemovedAppFromConfigs(context.Background(), env, "target-app", nil)
	if !res.CleanedGlobal {
		t.Errorf("CleanedGlobal = false, want true")
	}
	if len(res.Warnings) == 0 {
		t.Errorf("Warnings is empty, want non-fatal warning for unrelated missing app")
	}

	rawGlobal := readJSONFileMap(t, globalCfgPath)
	gApps, _ := rawGlobal["apps"].(map[string]any)
	if _, ok := gApps["target-app"]; ok {
		t.Errorf("global apps still contains target-app after fallback write: %#v", gApps)
	}
	if _, ok := gApps["keep-app"]; !ok {
		t.Errorf("global apps lost keep-app: %#v", gApps)
	}
	if _, ok := gApps["unrelated-missing"]; !ok {
		t.Errorf("global apps unexpectedly pruned unrelated-missing: %#v", gApps)
	}
}

func TestCLIAppRemoveCleansGlobalAndProjects(t *testing.T) {
	tmp := t.TempDir()
	t.Cleanup(func() { _ = ClearReadonlyTree(tmp) })
	homeDir := filepath.Join(tmp, "dg-home")
	stateDir := filepath.Join(tmp, "dg-state")
	projDir := filepath.Join(tmp, "repo-proj")
	env := RuntimeEnv{
		HomeDir:    homeDir,
		StateDir:   stateDir,
		AppsDir:    filepath.Join(homeDir, "apps"),
		PresetsDir: filepath.Join(homeDir, "presets"),
	}

	registerTestLocalApp(t, homeDir, "target-app", []string{"guard"})
	registerTestLocalApp(t, homeDir, "keep-app", []string{"guard"})

	globalCfgPath := filepath.Join(homeDir, "config.json")
	writeJSONFile(t, globalCfgPath, map[string]any{
		"version": 4,
		"apps": map[string]any{
			"target-app": map[string]any{"enabled": true},
			"keep-app":   map[string]any{"enabled": true},
		},
	})

	projCfgPath := filepath.Join(projDir, ".delivery-gate", "config.json")
	writeJSONFile(t, projCfgPath, map[string]any{
		"version":        4,
		"kind":           "repo",
		"repo":           "acme/cli-repo",
		"default_branch": "main",
		"apps": map[string]any{
			"target-app": map[string]any{"enabled": true},
			"keep-app":   map[string]any{"enabled": true},
		},
	})
	if _, err := RecordKnownProject(stateDir, projDir, "acme/cli-repo"); err != nil {
		t.Fatalf("RecordKnownProject: %v", err)
	}
	projSlug := ProjectSlug(canonicalProjectRoot(projDir), "acme/cli-repo")

	var outBuf, errBuf bytes.Buffer
	code := RunCLI(&CLIContext{
		Stdout: &outBuf,
		Stderr: &errBuf,
		Env:    env,
	}, []string{"app", "remove", "target-app", "--confirm-owner", "--json"})
	if code != 0 {
		t.Fatalf("app remove exited %d: stdout=%s stderr=%s", code, outBuf.String(), errBuf.String())
	}

	var payload map[string]any
	if err := json.Unmarshal(outBuf.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal app remove JSON %q: %v", outBuf.String(), err)
	}
	if got, _ := payload["cleaned_global"].(bool); !got {
		t.Errorf("cleaned_global = %#v, want true (payload: %#v)", payload["cleaned_global"], payload)
	}
	rawCleaned, ok := payload["cleaned_projects"].([]any)
	if !ok {
		t.Fatalf("cleaned_projects = %#v, want array (payload: %#v)", payload["cleaned_projects"], payload)
	}
	cleaned := make([]string, 0, len(rawCleaned))
	for _, item := range rawCleaned {
		if s, ok := item.(string); ok {
			cleaned = append(cleaned, s)
		}
	}
	if !slices.Contains(cleaned, projSlug) {
		t.Errorf("cleaned_projects = %v, want %q", cleaned, projSlug)
	}
	if _, exists := payload["warnings"]; !exists {
		t.Errorf("expected warnings key in app remove JSON payload: %#v", payload)
	}

	// Verify both configs removed target-app and retained keep-app.
	rawGlobal := readJSONFileMap(t, globalCfgPath)
	if gApps, _ := rawGlobal["apps"].(map[string]any); gApps["target-app"] != nil {
		t.Errorf("global config still contains target-app: %#v", gApps)
	} else if gApps["keep-app"] == nil {
		t.Errorf("global config lost keep-app: %#v", gApps)
	}
	rawProj := readJSONFileMap(t, projCfgPath)
	if pApps, _ := rawProj["apps"].(map[string]any); pApps["target-app"] != nil {
		t.Errorf("project config still contains target-app: %#v", pApps)
	} else if pApps["keep-app"] == nil {
		t.Errorf("project config lost keep-app: %#v", pApps)
	}
	if strings.Contains(errBuf.String(), "missing:target-app") {
		t.Errorf("unexpected missing:target-app in stderr: %s", errBuf.String())
	}
}
