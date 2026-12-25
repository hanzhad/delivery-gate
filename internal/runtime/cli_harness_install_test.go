package runtime

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestHarnessCLIInstallAndUninstall(t *testing.T) {
	homeDir := t.TempDir()
	projDir := t.TempDir()
	t.Cleanup(func() { _ = ClearReadonlyTree(homeDir) })
	logPath := filepath.Join(t.TempDir(), "harness-cli-calls.jsonl")
	t.Setenv("DG_DG1_HARNESS_HELPER", "1")
	t.Setenv("DG_DG1_HARNESS_LOG", logPath)

	lockApps := map[string]any{
		"dg1-harness": installDG1HarnessApp(t, homeDir, "dg1-harness", []string{"global"}),
	}
	writeTestLockfile(t, homeDir, lockApps)

	globalCfg := map[string]any{
		"version": 4,
		"apps": map[string]any{
			"dg1-harness": map[string]any{"enabled": true},
		},
	}
	rawCfg, err := json.MarshalIndent(globalCfg, "", "  ")
	if err != nil {
		t.Fatalf("marshal global config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(homeDir, "config.json"), rawCfg, 0o600); err != nil {
		t.Fatalf("write global config: %v", err)
	}

	cli, out, errBuf := newTestCLI(t, homeDir, projDir, "")
	if rc := RunHarnessCLI(context.Background(), cli, []string{"install", "--harness", "dg1-harness", "--json"}); rc != 0 {
		t.Fatalf("harness install rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}
	if res := decodeCLIJSON(t, out); res["ok"] != true {
		t.Fatalf("harness install = %v, want ok=true", res)
	}

	cli, out, errBuf = newTestCLI(t, homeDir, projDir, "")
	if rc := RunHarnessCLI(context.Background(), cli, []string{"uninstall", "--harness", "dg1-harness", "--json"}); rc != 0 {
		t.Fatalf("harness uninstall rc=%d out=%s err=%s", rc, out.String(), errBuf.String())
	}
	if res := decodeCLIJSON(t, out); res["ok"] != true {
		t.Fatalf("harness uninstall = %v, want ok=true", res)
	}

	calls := readDG1HarnessCalls(t, logPath)
	if len(calls) != 2 || calls[0].Method != "harness.install" || calls[1].Method != "harness.uninstall" {
		t.Fatalf("recorded calls = %+v, want [harness.install, harness.uninstall]", calls)
	}
}
