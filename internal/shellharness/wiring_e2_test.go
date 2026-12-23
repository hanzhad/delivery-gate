package shellharness

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/hanzhad/delivery-gate/internal/core"
	rt "github.com/hanzhad/delivery-gate/internal/runtime"
	"github.com/hanzhad/delivery-gate/internal/shellharness/argv"
	"github.com/hanzhad/delivery-gate/internal/shellharness/dispatch"
	"github.com/hanzhad/delivery-gate/internal/shellharness/ux"
)

func TestRunShellHarnessCLIElevatedPathFlags(t *testing.T) {
	if os.Geteuid() == 0 {
		return
	}
	for _, sub := range []string{"install", "uninstall"} {
		t.Run(sub, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			args := []string{sub, "--elevated-path", "--json"}
			if sub == "install" {
				args = []string{sub, "--confirm-owner", "--no-profile", "--elevated-path", "--json"}
			}
			code := RunShellHarnessCLI(context.Background(), &rt.CLIContext{
				Env:    rt.RuntimeEnv{HomeDir: t.TempDir(), StateDir: t.TempDir()},
				Cwd:    t.TempDir(),
				Stdout: &out,
				Stderr: &errBuf,
			}, args)
			if code == 0 {
				t.Fatalf("%s --elevated-path unexpectedly succeeded without elevation", sub)
			}
			var resp map[string]any
			if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
				t.Fatalf("invalid JSON response %q (stderr=%q): %v", out.String(), errBuf.String(), err)
			}
			if resp["code"] != "ELEVATION_REQUIRED" {
				t.Fatalf("expected ELEVATION_REQUIRED, got %v", resp)
			}
		})
	}
}

func TestRunShellHarnessCLIPropagatesInterceptDiscoveryError(t *testing.T) {
	homeDir := t.TempDir()
	lockPath := filepath.Join(homeDir, "apps.lock.json")
	if err := os.WriteFile(lockPath, []byte("{corrupt-json"), 0o600); err != nil {
		t.Fatalf("write corrupt lockfile: %v", err)
	}

	var out, errBuf bytes.Buffer
	code := RunShellHarnessCLI(context.Background(), &rt.CLIContext{
		Env:    rt.RuntimeEnv{HomeDir: homeDir, StateDir: t.TempDir()},
		Cwd:    t.TempDir(),
		Stdout: &out,
		Stderr: &errBuf,
	}, []string{"install", "--confirm-owner", "--no-profile", "--json"})
	if code == 0 {
		t.Fatalf("expected install to fail closed on corrupt lockfile")
	}
	var resp map[string]any
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("invalid JSON response %q (stderr=%q): %v", out.String(), errBuf.String(), err)
	}
	if resp["ok"] != false || resp["code"] != "INSTALL_FAILED" {
		t.Fatalf("expected ok=false code=INSTALL_FAILED, got %v", resp)
	}
	if err := RefreshShims(homeDir); err == nil {
		t.Fatalf("expected RefreshShims to fail closed on corrupt lockfile")
	}
}

func TestTryMulticallAndDispatchDeclarativeIntercept(t *testing.T) {
	homeDir := t.TempDir()
	appDir := filepath.Join(homeDir, "apps", "archive-test-guard")
	if err := os.MkdirAll(appDir, 0o700); err != nil {
		t.Fatalf("mkdir app dir: %v", err)
	}
	scriptBody := []byte("#!/bin/sh\nexit 0\n")
	if err := os.WriteFile(filepath.Join(appDir, "run.sh"), scriptBody, 0o755); err != nil {
		t.Fatalf("write run.sh: %v", err)
	}
	scriptSum := sha256.Sum256(scriptBody)
	scriptHash := hex.EncodeToString(scriptSum[:])
	manifest := map[string]any{
		"name":        "archive-test-guard",
		"api_version": 1,
		"kind":        "script",
		"provides":    []any{"guard"},
		"scopes":      []any{"global"},
		"entrypoint":  []any{"sh", "run.sh"},
		"harness":     map[string]any{"intercept": []any{"tar"}},
		"files":       map[string]any{"run.sh": scriptHash},
	}
	rawMF, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "app.json"), rawMF, 0o600); err != nil {
		t.Fatalf("write app.json: %v", err)
	}
	mfSum := sha256.Sum256(rawMF)
	mfHash := hex.EncodeToString(mfSum[:])
	lock := map[string]any{
		"schema":  1,
		"presets": map[string]any{},
		"apps": map[string]any{
			"archive-test-guard": map[string]any{
				"version":      "1.0.0",
				"source":       "official",
				"source_url":   "",
				"platform":     "any",
				"installed_at": "2026-01-01T00:00:00Z",
				"api_version":  1,
				"kind":         "script",
				"entrypoint":   "app.json",
				"files":        map[string]any{"run.sh": scriptHash, "app.json": mfHash},
			},
		},
	}
	rawLock, _ := json.MarshalIndent(lock, "", "  ")
	if err := os.WriteFile(filepath.Join(homeDir, "apps.lock.json"), rawLock, 0o600); err != nil {
		t.Fatalf("write apps.lock.json: %v", err)
	}
	cfg := map[string]any{
		"version": 4,
		"apps": map[string]any{
			"archive-test-guard": map[string]any{"enabled": true},
		},
	}
	rawCfg, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.WriteFile(filepath.Join(homeDir, "config.json"), rawCfg, 0o600); err != nil {
		t.Fatalf("write config.json: %v", err)
	}

	var out, errBuf bytes.Buffer
	code := RunShellHarnessCLI(context.Background(), &rt.CLIContext{
		Env:    rt.RuntimeEnv{HomeDir: homeDir, StateDir: t.TempDir()},
		Cwd:    t.TempDir(),
		Stdout: &out,
		Stderr: &errBuf,
	}, []string{"install", "--confirm-owner", "--no-profile", "--json"})
	if code != 0 {
		t.Fatalf("shell-harness install failed (code=%d): out=%s err=%s", code, out.String(), errBuf.String())
	}

	t.Setenv("DELIVERY_GATE_HOME", homeDir)
	_, ok := TryMulticall(filepath.Join(homeDir, "shims", "tar"), []string{"-xf", "a.tar"})
	if !ok {
		t.Fatalf("expected TryMulticall to recognize declared harness.intercept tool tar")
	}

	fakeBinDir := t.TempDir()
	fakeTar := filepath.Join(fakeBinDir, "tar")
	if err := os.WriteFile(fakeTar, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatalf("write fake tar: %v", err)
	}
	guardCalled := false
	var gotNorm []string
	exitCode := dispatch.Dispatch(context.Background(), "tar", []string{"-xf", "a.tar"}, dispatch.Options{
		ShimDir:             filepath.Join(homeDir, "shims"),
		PathEnv:             fakeBinDir,
		Cwd:                 t.TempDir(),
		Env:                 []string{"PATH=" + fakeBinDir},
		ForceNonInteractive: true,
		ForceGuard:          true,
		Guard: func(_ context.Context, cls argv.Classification, _ string, _ []string) ux.GuardVerdict {
			guardCalled = true
			gotNorm = slices.Clone(cls.NormalizedCmd)
			return ux.GuardVerdict{Action: core.GuardActionDeny, Reason: "blocked by test"}
		},
		Exec: func(_ dispatch.ExecOptions) int {
			t.Fatalf("native exec must not run when guard denies")
			return 0
		},
	})
	if !guardCalled {
		t.Fatalf("expected opts.Guard to be invoked for declared intercept tool tar")
	}
	wantNorm := []string{"tar", "-xf", "a.tar"}
	if !slices.Equal(gotNorm, wantNorm) {
		t.Fatalf("NormalizedCmd = %v, want %v", gotNorm, wantNorm)
	}
	if exitCode == 0 {
		t.Fatalf("expected non-zero exit code when guard denies tar")
	}
}
