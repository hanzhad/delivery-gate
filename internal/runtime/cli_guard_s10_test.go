package runtime

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/hanzhad/delivery-gate/internal/core"
)

func TestStaticWritableRootsNoHardcodedStateDirWorktrees(t *testing.T) {
	stateDir := filepath.Join(t.TempDir(), "dg-state")
	hardcoded := filepath.Join(stateDir, "worktrees")
	env := RuntimeEnv{StateDir: stateDir}

	if roots := staticWritableRoots(nil, env); slices.Contains(roots, hardcoded) {
		t.Errorf("staticWritableRoots(nil) unexpectedly contains hardcoded %q: %v", hardcoded, roots)
	}

	cfgNoWS := &core.ProjectConfig{
		Apps: []core.AppBinding{
			{ID: "fg", App: "fg-app", Enabled: true, Provides: []string{"forge"}},
		},
	}
	if roots := staticWritableRoots(cfgNoWS, env); slices.Contains(roots, hardcoded) {
		t.Errorf("staticWritableRoots(no workspace) unexpectedly contains hardcoded %q: %v", hardcoded, roots)
	}

	customRoot := filepath.Join(t.TempDir(), "custom-wt")
	cfgWithWS := &core.ProjectConfig{
		Apps: []core.AppBinding{
			{
				ID:       "ws",
				App:      "ws-app",
				Enabled:  true,
				Provides: []string{"workspace"},
				Options:  map[string]any{"writable_roots": []any{customRoot}},
			},
		},
	}
	roots := staticWritableRoots(cfgWithWS, env)
	if !slices.Contains(roots, customRoot) {
		t.Errorf("staticWritableRoots(with workspace) missing custom root %q: %v", customRoot, roots)
	}
	if slices.Contains(roots, hardcoded) {
		t.Errorf("staticWritableRoots(with workspace) unexpectedly contains hardcoded %q: %v", hardcoded, roots)
	}
}

func TestRunGuardStopDispatchesGuardStopRPCAndAllowsWhenNone(t *testing.T) {
	homeDir := t.TempDir()
	t.Cleanup(func() { _ = ClearReadonlyTree(homeDir) })

	// Case 1: Project with no workspace or guard apps returns allow.
	repoNoStop := t.TempDir()
	installTestApp(t, homeDir, "fg-only", []string{"forge"}, "", "")
	writeTestProjectConfig(t, repoNoStop, "owner/repo-no-stop", map[string]any{
		"fg": map[string]any{"app": "fg-only", "enabled": true},
	})
	cli, out, _ := newTestCLI(t, homeDir, repoNoStop, `{"session_id":"s1","cwd":"`+filepath.ToSlash(repoNoStop)+`"}`)
	if rc := RunGuardCLI(context.Background(), cli, []string{"stop", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard stop (no stop apps) rc=%d out=%s", rc, out.String())
	}
	if m := decodeCLIJSON(t, out); m["action"] != "allow" {
		t.Errorf("guard stop (no stop apps) = %v, want allow", m)
	}

	// Case 2: Project with active guard/workspace app dispatches `guard.stop` RPC and honors deny.
	repoWithStop := t.TempDir()
	installS10HelperApp(t, homeDir, "s10-stop-guard", []string{"guard"})
	writeTestProjectConfig(t, repoWithStop, "owner/repo-with-stop", map[string]any{
		"stop-guard": map[string]any{
			"app":     "s10-stop-guard",
			"enabled": true,
			"options": map[string]any{
				"stop_action": "deny",
				"stop_reason": "active-lease-from-guard-stop-rpc",
			},
		},
	})
	cli, out, _ = newTestCLI(t, homeDir, repoWithStop, `{"session_id":"s2","cwd":"`+filepath.ToSlash(repoWithStop)+`"}`)
	if rc := RunGuardCLI(context.Background(), cli, []string{"stop", "--stdin-json"}); rc != 0 {
		t.Fatalf("guard stop (with stop app) rc=%d out=%s", rc, out.String())
	}
	res := decodeCLIJSON(t, out)
	if res["action"] != "deny" {
		t.Errorf("guard stop (with stop app) action=%v, want deny (full=%v)", res["action"], res)
	}
	if !strings.Contains(strVal(res["reason"]), "active-lease-from-guard-stop-rpc") {
		t.Errorf("guard stop (with stop app) reason=%q, want substring active-lease-from-guard-stop-rpc", strVal(res["reason"]))
	}
}

func TestCliGuardNoLegacyPythonModuleAliases(t *testing.T) {
	data, err := os.ReadFile("cli_guard.go")
	if err != nil {
		t.Fatalf("read cli_guard.go: %v", err)
	}
	src := string(data)
	for _, legacy := range []string{`"core.cli"`, `"runtime.cli"`} {
		if strings.Contains(src, legacy) {
			t.Errorf("cli_guard.go still contains legacy Python module alias %s", legacy)
		}
	}
}