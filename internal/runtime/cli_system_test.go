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
	"time"

	"github.com/hanzhad/delivery-gate/internal/core"
)

type stubSysForge struct {
	core.ForgePort
	branchSHA string
}

func (f *stubSysForge) CurrentActor(_ context.Context) (string, error) { return "bot", nil }
func (f *stubSysForge) FindOpenPRsByHead(_ context.Context, _, _ string) ([]core.PRSnapshot, error) {
	return nil, nil
}
func (f *stubSysForge) EnsureRemoteBranch(_ context.Context, _, _, _ string) (string, error) {
	return f.branchSHA, nil
}
func (f *stubSysForge) PostComment(_ context.Context, _ string, _ int, _ string) error { return nil }

func TestRunSetupDoctorAndUpgradeCLI(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })
	env := map[string]string{"DELIVERY_GATE_HOME": home}

	scriptBody := []byte("#!/bin/sh\necho ok\n")
	mfBytes, _ := json.Marshal(map[string]any{
		"schema": 1, "api_version": 1, "name": "demo", "version": "1.0.0",
		"entrypoint": "run.sh", "files": map[string]any{"run.sh": shaHex(scriptBody)},
	})
	idxBytes, _ := json.Marshal(map[string]any{
		"schema":       1,
		"default_apps": []any{"demo"},
		"apps": map[string]any{
			"demo": map[string]any{"version": "1.0.0", "manifest_url": "apps/demo/app.json", "manifest_sha256": shaHex(mfBytes)},
		},
	})
	relBytes, _ := json.Marshal(map[string]any{"tag_name": "v3.1.0", "assets": []any{}})
	urls := map[string][]byte{
		"https://cdn.example.test/index.json":         idxBytes,
		"https://cdn.example.test/apps/demo/app.json": mfBytes,
		"https://cdn.example.test/apps/demo/run.sh":   scriptBody,
		"https://rel.example.test/latest":             relBytes,
	}
	netCfg := MarketplaceNet{
		OfficialIndexURL: "https://cdn.example.test/index.json",
		HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
			if b, ok := urls[rawURL]; ok {
				return b, nil
			}
			return nil, errors.New("404: " + rawURL)
		},
	}

	var out, errBuf bytes.Buffer
	code := RunSetupCLI([]string{"--json"}, &out, &errBuf, SysCLIOptions{Env: env, Net: netCfg})
	if code != 0 || !strings.Contains(out.String(), `"demo"`) {
		t.Fatalf("RunSetupCLI = (code=%d, out=%q, err=%q)", code, out.String(), errBuf.String())
	}

	out.Reset()
	code = RunSetupCLI([]string{"--offline", "--json"}, &out, &errBuf, SysCLIOptions{Env: env, Net: netCfg})
	if code != 7 {
		t.Errorf("RunSetupCLI --offline code = %d, want 7", code)
	}

	out.Reset()
	code = RunDoctorCLI([]string{"--json"}, &out, &errBuf, SysCLIOptions{Env: env})
	if code != 0 || !strings.Contains(out.String(), `"ok": true`) {
		t.Fatalf("RunDoctorCLI clean = (code=%d, out=%q)", code, out.String())
	}

	// Global .env makes doctor fail with exit code 1.
	envFile := filepath.Join(home, ".env")
	if err := os.WriteFile(envFile, []byte("K=V\n"), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	out.Reset()
	code = RunDoctorCLI([]string{"--json"}, &out, &errBuf, SysCLIOptions{Env: env})
	if code != 1 {
		t.Errorf("RunDoctorCLI with global .env code = %d, want 1", code)
	}
	_ = os.Remove(envFile)

	// Upgrade --check (read-only A-12).
	out.Reset()
	code = RunUpgradeCLI([]string{"--check", "--release-url", "https://rel.example.test/latest", "--json"}, &out, &errBuf, SysCLIOptions{
		Env:            env,
		CurrentVersion: "3.0.0",
		Net:            netCfg,
	})
	if code != 0 || !strings.Contains(out.String(), `"update_available": true`) {
		t.Fatalf("RunUpgradeCLI --check = (code=%d, out=%q)", code, out.String())
	}
}

func TestRunDiffCheckStagingAndReceiptCLI(t *testing.T) {
	sampleDiff := strings.Join([]string{
		"diff --git a/pkg/app.go b/pkg/app.go",
		"new file mode 100644",
		"--- /dev/null",
		"+++ b/pkg/app.go",
		"@@ -0,0 +1,4 @@",
		"+package pkg",
		"+func A() {}",
		"+func B() {}",
		"+func C() {}",
		"",
	}, "\n")

	var out, errBuf bytes.Buffer
	code := RunDiffCheckCLI([]string{"--json", "--max-prod-lines", "10"}, &out, &errBuf, SysCLIOptions{
		GitDiff: func(_, _ string) (string, error) { return sampleDiff, nil },
	})
	if code != 0 || !strings.Contains(out.String(), `"ok": true`) {
		t.Fatalf("RunDiffCheckCLI pass = (code=%d, out=%q)", code, out.String())
	}

	out.Reset()
	code = RunDiffCheckCLI([]string{"--json", "--max-prod-lines", "2"}, &out, &errBuf, SysCLIOptions{
		GitDiff: func(_, _ string) (string, error) { return sampleDiff, nil },
	})
	if code != 1 || !strings.Contains(out.String(), `"SLICE_TOO_LARGE"`) {
		t.Fatalf("RunDiffCheckCLI over budget = (code=%d, out=%q)", code, out.String())
	}

	out.Reset()
	code = RunDiffCheckCLI([]string{"--json", "--max-prod-lines", "2", "--test-glob", "pkg/**"}, &out, &errBuf, SysCLIOptions{
		GitDiff: func(_, _ string) (string, error) { return sampleDiff, nil },
	})
	if code != 0 {
		t.Fatalf("RunDiffCheckCLI reclassified as test = (code=%d, out=%q)", code, out.String())
	}

	// Staging init & check + Receipt verify.
	tmp := t.TempDir()
	stateDir := filepath.Join(tmp, "state")
	env := map[string]string{"DELIVERY_GATE_HOME": filepath.Join(tmp, "home"), "PR_GATE_STATE_DIR": stateDir}
	fg := &stubSysForge{branchSHA: strings.Repeat("a", 40)}

	out.Reset()
	code = RunStagingCLI([]string{"init", "staging/feat", "--repo", "acme/demo", "--json"}, &out, &errBuf, SysCLIOptions{Env: env})
	if code != 7 {
		t.Errorf("RunStagingCLI init without forge code = %d, want 7", code)
	}

	out.Reset()
	code = RunStagingCLI([]string{"init", "staging/feat", "--repo", "acme/demo", "--json"}, &out, &errBuf, SysCLIOptions{Env: env, Forge: fg})
	if code != 0 || !strings.Contains(out.String(), `"staging/feat"`) {
		t.Fatalf("RunStagingCLI init = (code=%d, out=%q, err=%q)", code, out.String(), errBuf.String())
	}

	out.Reset()
	code = RunStagingCLI([]string{"check", "staging/feat", "--repo", "acme/demo", "--json"}, &out, &errBuf, SysCLIOptions{Env: env, Forge: fg})
	if code != 0 {
		t.Fatalf("RunStagingCLI check = (code=%d, out=%q)", code, out.String())
	}

	st := core.NewStateStore(stateDir)
	headSHA := strings.Repeat("b", 40)
	if _, err := st.SaveReceipt(core.GateReceipt{
		Schema:       1,
		AllowRelease: true,
		Repo:         "acme/demo",
		PR:           12,
		HeadSHA:      headSHA,
		BaseRef:      "main",
		Status:       core.ReceiptStatusMerged,
		RecordedAt:   time.Now().UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("SaveReceipt: %v", err)
	}

	out.Reset()
	code = RunReceiptCLI([]string{"verify", "--repo", "acme/demo", "--workspace-id", "ws-1", "--branch", "feat/demo", "--head-sha", headSHA, "--json"}, &out, &errBuf, SysCLIOptions{Env: env})
	if code != 0 {
		t.Fatalf("RunReceiptCLI verify = (code=%d, out=%q)", code, out.String())
	}

	out.Reset()
	code = RunReceiptCLI([]string{"verify", "--repo", "acme/demo", "--workspace-id", "ws-1", "--branch", "feat/demo", "--head-sha", strings.Repeat("c", 40), "--json"}, &out, &errBuf, SysCLIOptions{Env: env})
	if code == 0 {
		t.Errorf("RunReceiptCLI verify missing receipt should return non-zero, got 0")
	}
}

func TestRunStagingCLIFlagOrderingAndHelp(t *testing.T) {
	tmp := t.TempDir()
	env := map[string]string{
		"DELIVERY_GATE_HOME": filepath.Join(tmp, "home"),
		"PR_GATE_STATE_DIR":  filepath.Join(tmp, "state"),
	}
	fg := &stubSysForge{branchSHA: strings.Repeat("d", 40)}

	var out, errBuf bytes.Buffer
	if code := RunStagingCLI([]string{"init", "--help"}, &out, &errBuf, SysCLIOptions{Env: env}); code != 0 {
		t.Fatalf("staging init --help code = %d, want 0 (err=%q)", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	code := RunStagingCLI([]string{"init", "--repo", "acme/demo", "staging/feat", "--json"}, &out, &errBuf, SysCLIOptions{Env: env, Forge: fg})
	if code != 0 || !strings.Contains(out.String(), `"staging/feat"`) {
		t.Fatalf("staging init flags-before-branch = (code=%d, out=%q, err=%q)", code, out.String(), errBuf.String())
	}
}
