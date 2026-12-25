package runtime

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"testing"

	"github.com/hanzhad/delivery-gate/internal/core"
)

func TestReconcileGlobalHarnessesInstallAndUninstall(t *testing.T) {
	homeDir := t.TempDir()
	t.Cleanup(func() { _ = ClearReadonlyTree(homeDir) })
	logPath := filepath.Join(t.TempDir(), "harness-calls.jsonl")
	t.Setenv("DG_DG1_HARNESS_HELPER", "1")
	t.Setenv("DG_DG1_HARNESS_LOG", logPath)

	lockApps := map[string]any{}
	installLockedTestApp(t, homeDir, "alpha-guard", map[string]any{
		"name":        "alpha-guard",
		"api_version": 1,
		"kind":        "script",
		"provides":    []any{"guard"},
		"scopes":      []any{"global"},
		"harness":     map[string]any{"intercept": []any{"7z", "tar"}},
	}, lockApps)
	lockApps["dg1-harness"] = installDG1HarnessApp(t, homeDir, "dg1-harness", []string{"global"})
	writeTestLockfile(t, homeDir, lockApps)

	globalCfg := map[string]any{
		"version": 4,
		"apps": map[string]any{
			"alpha-guard": map[string]any{"enabled": true},
			"dg1-harness": map[string]any{"enabled": true, "options": map[string]any{"mode": "strict"}},
		},
	}
	rawCfg, err := json.MarshalIndent(globalCfg, "", "  ")
	if err != nil {
		t.Fatalf("marshal global config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(homeDir, "config.json"), rawCfg, 0o600); err != nil {
		t.Fatalf("write global config: %v", err)
	}

	nextApps := []core.AppBinding{
		{
			ID:       "dg1-harness",
			App:      "dg1-harness",
			Enabled:  true,
			Provides: []string{"harness"},
			Options:  map[string]any{"mode": "strict"},
		},
	}

	if err := ReconcileGlobalHarnesses(context.Background(), homeDir, nil, nextApps); err != nil {
		t.Fatalf("ReconcileGlobalHarnesses(install) failed: %v", err)
	}

	calls := readDG1HarnessCalls(t, logPath)
	if len(calls) != 1 || calls[0].Method != "harness.install" {
		t.Fatalf("calls after install = %+v, want single harness.install", calls)
	}
	p := calls[0].Params
	if p["scope"] != "global" {
		t.Errorf("harness.install scope = %v, want %q", p["scope"], "global")
	}
	if opts, ok := p["options"].(map[string]any); !ok || opts["mode"] != "strict" {
		t.Errorf("harness.install options = %#v, want mode=strict", p["options"])
	}
	if bin, _ := p["delivery_gate_bin"].(string); bin == "" {
		t.Errorf("harness.install delivery_gate_bin is empty, want non-empty path")
	}
	if p["os_name"] != goruntime.GOOS {
		t.Errorf("harness.install os_name = %v, want %q", p["os_name"], goruntime.GOOS)
	}
	gotTools := toStringSlice(p["intercept_tools"])
	wantTools := []string{"7z", "tar"}
	if !slices.Equal(gotTools, wantTools) {
		t.Errorf("harness.install intercept_tools = %v, want %v", gotTools, wantTools)
	}

	disabledApps := []core.AppBinding{
		{
			ID:       "dg1-harness",
			App:      "dg1-harness",
			Enabled:  false,
			Provides: []string{"harness"},
		},
	}
	if err := ReconcileGlobalHarnesses(context.Background(), homeDir, nextApps, disabledApps); err != nil {
		t.Fatalf("ReconcileGlobalHarnesses(disable) failed: %v", err)
	}
	calls = readDG1HarnessCalls(t, logPath)
	if len(calls) != 2 || calls[1].Method != "harness.uninstall" {
		t.Fatalf("calls after disable = %+v, want trailing harness.uninstall", calls)
	}

	if err := ReconcileGlobalHarnesses(context.Background(), homeDir, nextApps, nil); err != nil {
		t.Fatalf("ReconcileGlobalHarnesses(remove) failed: %v", err)
	}
	calls = readDG1HarnessCalls(t, logPath)
	if len(calls) != 3 || calls[2].Method != "harness.uninstall" {
		t.Fatalf("calls after remove = %+v, want trailing harness.uninstall", calls)
	}
}
