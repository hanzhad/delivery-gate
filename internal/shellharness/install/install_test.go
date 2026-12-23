package install

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"testing"

	"github.com/hanzhad/delivery-gate/internal/shellharness/argv"
)

func newTestManager(t *testing.T) (*Manager, string, string) {
	t.Helper()
	root := t.TempDir()
	home := filepath.Join(root, "dg-home")
	userHome := filepath.Join(root, "user-home")
	binDir := filepath.Join(home, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}
	if err := os.MkdirAll(userHome, 0o700); err != nil {
		t.Fatalf("mkdir user home: %v", err)
	}
	binName := "delivery-gate"
	if goruntime.GOOS == "windows" {
		binName = "delivery-gate.exe"
	}
	binPath := filepath.Join(binDir, binName)
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\necho v1\n"), 0o755); err != nil {
		t.Fatalf("write fake binary: %v", err)
	}
	mgr := &Manager{
		HomeDir:        home,
		UserHome:       userHome,
		BinaryPath:     binPath,
		GOOS:           goruntime.GOOS,
		ProfileTargets: []string{filepath.Join(userHome, ".profile")},
	}
	return mgr, home, userHome
}

func assertInstallErrCode(t *testing.T, err error, wantCode string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error code %q, got nil", wantCode)
	}
	var ie *Error
	if !errors.As(err, &ie) {
		t.Fatalf("expected *install.Error(%s), got %T: %v", wantCode, err, err)
	}
	if ie.Code != wantCode {
		t.Fatalf("error code = %q, want %q (msg=%q)", ie.Code, wantCode, ie.Message)
	}
}

func TestInstallRequiresConfirmOwner(t *testing.T) {
	mgr, home, _ := newTestManager(t)
	_, err := mgr.Install(InstallOptions{ConfirmOwner: false})
	assertInstallErrCode(t, err, ErrOwnerConfirmationRequired)
	if _, statErr := os.Stat(filepath.Join(home, "shell-harness.json")); !os.IsNotExist(statErr) {
		t.Fatalf("manifest must not be created without ConfirmOwner, statErr=%v", statErr)
	}
}

func TestInstallStatusUninstallIdempotent(t *testing.T) {
	mgr, home, userHome := newTestManager(t)
	profile := filepath.Join(userHome, ".profile")
	origProfile := []byte("export PATH=\"$HOME/bin:$PATH\"\n")
	if err := os.WriteFile(profile, origProfile, 0o600); err != nil {
		t.Fatalf("write profile: %v", err)
	}

	m1, err := mgr.Install(InstallOptions{ConfirmOwner: true})
	if err != nil {
		t.Fatalf("first Install: %v", err)
	}
	if m1.State != StateInstalled {
		t.Fatalf("state = %q, want %q", m1.State, StateInstalled)
	}
	if len(m1.Shims) != len(argv.ManagedTools()) {
		t.Fatalf("shims count = %d, want %d", len(m1.Shims), len(argv.ManagedTools()))
	}

	manifestPath := filepath.Join(home, "shell-harness.json")
	st, err := os.Stat(manifestPath)
	if err != nil {
		t.Fatalf("stat manifest: %v", err)
	}
	if goruntime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("manifest mode = %o, want 0600", st.Mode().Perm())
	}

	rawManifest, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatalf("read manifest: %v", err)
	}
	var parsed Manifest
	if err := json.Unmarshal(rawManifest, &parsed); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}
	if parsed.State != StateInstalled {
		t.Fatalf("persisted state = %q, want %q", parsed.State, StateInstalled)
	}

	// Second Install must be idempotent (no duplicate marker blocks).
	if _, err := mgr.Install(InstallOptions{ConfirmOwner: true}); err != nil {
		t.Fatalf("second Install: %v", err)
	}
	afterSecond, err := os.ReadFile(profile)
	if err != nil {
		t.Fatalf("read profile after second Install: %v", err)
	}
	if count := strings.Count(string(afterSecond), MarkerBegin); count != 1 {
		t.Fatalf("MarkerBegin count = %d, want 1", count)
	}

	status, err := mgr.Status()
	if err != nil {
		t.Fatalf("Status: %v", err)
	}
	if status.State != StateInstalled {
		t.Fatalf("status.State = %q, want %q", status.State, StateInstalled)
	}

	if err := mgr.Uninstall(); err != nil {
		t.Fatalf("first Uninstall: %v", err)
	}
	restored, err := os.ReadFile(profile)
	if err != nil {
		t.Fatalf("read restored profile: %v", err)
	}
	if string(restored) != string(origProfile) {
		t.Fatalf("profile mismatch after Uninstall:\ngot:  %q\nwant: %q", restored, origProfile)
	}
	if _, err := os.Stat(manifestPath); !os.IsNotExist(err) {
		t.Fatalf("manifest still exists after Uninstall: %v", err)
	}

	// Second Uninstall must succeed cleanly.
	if err := mgr.Uninstall(); err != nil {
		t.Fatalf("second Uninstall: %v", err)
	}
	statusAfter, err := mgr.Status()
	if err != nil {
		t.Fatalf("Status after Uninstall: %v", err)
	}
	if statusAfter.State != StateNotInstalled {
		t.Fatalf("statusAfter.State = %q, want %q", statusAfter.State, StateNotInstalled)
	}
}

func TestRefreshShimsReadOnlyAndShimInUse(t *testing.T) {
	mgr, _, _ := newTestManager(t)
	if _, err := mgr.Install(InstallOptions{ConfirmOwner: true}); err != nil {
		t.Fatalf("Install: %v", err)
	}

	// Simulate upgraded binary and read-only shim.
	if err := os.WriteFile(mgr.BinaryPath, []byte("#!/bin/sh\necho v2\n"), 0o755); err != nil {
		t.Fatalf("update binary: %v", err)
	}
	shimsDir := filepath.Join(mgr.HomeDir, "shims")
	gitShim := filepath.Join(shimsDir, "git")
	if goruntime.GOOS == "windows" {
		gitShim += ".exe"
	}
	_ = os.Chmod(gitShim, 0o444)

	res, err := mgr.RefreshShims()
	if err != nil {
		t.Fatalf("RefreshShims (read-only): %v", err)
	}
	if len(res.Updated) == 0 {
		t.Fatalf("expected updated shims, got %#v", res)
	}

	// Simulate SHIM_IN_USE permission failure during rotation.
	mgr.Faults = &FaultInjector{
		ReplaceFn: func(oldPath, newPath string) error {
			if strings.Contains(filepath.Base(newPath), "git") || strings.Contains(filepath.Base(oldPath), "git") {
				return os.ErrPermission
			}
			return os.Rename(oldPath, newPath)
		},
	}
	staleRes, err := mgr.RefreshShims()
	if err != nil {
		t.Fatalf("RefreshShims must be non-fatal on SHIM_IN_USE, got error: %v", err)
	}
	if !slices.Contains(staleRes.Stale, "git") {
		t.Fatalf("expected git in stale list, got %#v", staleRes)
	}
	hasWarn := false
	for _, w := range staleRes.Warnings {
		if strings.Contains(w, ErrShimInUse) {
			hasWarn = true
			break
		}
	}
	if !hasWarn {
		t.Fatalf("expected %s warning, got %#v", ErrShimInUse, staleRes.Warnings)
	}
	status, err := mgr.Status()
	if err != nil {
		t.Fatalf("Status after SHIM_IN_USE: %v", err)
	}
	if !status.Stale || !slices.Contains(status.Warnings, WarnShimsStale) {
		t.Fatalf("expected Stale=true and %s warning, got %#v", WarnShimsStale, status)
	}
}