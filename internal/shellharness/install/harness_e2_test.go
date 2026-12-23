package install

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/hanzhad/delivery-gate/internal/shellharness/argv"
)

type fakePathStore struct {
	vals    map[string]string
	typs    map[string]string
	writes  []string
	failErr error
}

func newFakePathStore() *fakePathStore {
	return &fakePathStore{
		vals: map[string]string{"hkcu": `C:\UserBin`, "hklm": `C:\Windows\System32`},
		typs: map[string]string{"hkcu": "REG_EXPAND_SZ", "hklm": "REG_EXPAND_SZ"},
	}
}

func (f *fakePathStore) Read(scope string) (string, string, error) {
	return f.vals[scope], f.typs[scope], nil
}

func (f *fakePathStore) Write(scope, value, valueType string) error {
	f.writes = append(f.writes, scope)
	if f.failErr != nil && scope == "hklm" {
		return f.failErr
	}
	f.vals[scope] = value
	f.typs[scope] = valueType
	return nil
}

func newE2TestManager(t *testing.T, goos string, ps *fakePathStore) (*Manager, string) {
	t.Helper()
	homeDir := t.TempDir()
	userHome := t.TempDir()
	binPath := filepath.Join(t.TempDir(), "delivery-gate")
	if err := os.WriteFile(binPath, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatalf("write fake binary: %v", err)
	}
	return &Manager{
		HomeDir:    homeDir,
		UserHome:   userHome,
		BinaryPath: binPath,
		GOOS:       goos,
		PathStore:  ps,
	}, homeDir
}

func TestInstallMergesExtraToolsAndValidatesNames(t *testing.T) {
	mgr, _ := newE2TestManager(t, "linux", nil)
	mgr.ExtraTools = []string{"unzip", "tar", "GIT"}

	mf, err := mgr.Install(InstallOptions{ConfirmOwner: true, NoProfile: true})
	if err != nil {
		t.Fatalf("Install failed: %v", err)
	}

	for _, base := range argv.ManagedTools() {
		if !slices.Contains(mf.Shims, base) {
			t.Fatalf("missing MVP shim %q in %v", base, mf.Shims)
		}
	}
	for _, extra := range []string{"tar", "unzip"} {
		if !slices.Contains(mf.Shims, extra) {
			t.Fatalf("missing extra shim %q in %v", extra, mf.Shims)
		}
		if _, err := os.Lstat(filepath.Join(mf.ShimsDir, extra)); err != nil {
			t.Fatalf("expected extra shim file for %q: %v", extra, err)
		}
	}
	if len(mf.Shims) != len(argv.ManagedTools())+2 {
		t.Fatalf("unexpected shim count: got %d (%v), want %d", len(mf.Shims), mf.Shims, len(argv.ManagedTools())+2)
	}

	ref, err := mgr.RefreshShims()
	if err != nil {
		t.Fatalf("RefreshShims failed: %v", err)
	}
	for _, extra := range []string{"tar", "unzip"} {
		if !slices.Contains(ref.Updated, extra) {
			t.Fatalf("expected RefreshShims to update %q, got %v", extra, ref.Updated)
		}
	}

	badMgr, _ := newE2TestManager(t, "linux", nil)
	badMgr.ExtraTools = []string{"../escape"}
	if _, err := badMgr.Install(InstallOptions{ConfirmOwner: true, NoProfile: true}); err == nil {
		t.Fatalf("expected error for invalid extra tool name")
	}

	wsMgr, _ := newE2TestManager(t, "linux", nil)
	wsMgr.ExtraTools = []string{"my tool"}
	if _, err := wsMgr.Install(InstallOptions{ConfirmOwner: true, NoProfile: true}); err == nil {
		t.Fatalf("expected error for whitespace extra tool name")
	}
}

func TestInstallElevatedPathOptInAndNonElevatedFailure(t *testing.T) {
	ps := newFakePathStore()
	mgr, homeDir := newE2TestManager(t, "windows", ps)
	mgr.IsElevated = func() bool { return false }

	if _, err := mgr.Install(InstallOptions{ConfirmOwner: true, NoProfile: true}); err != nil {
		t.Fatalf("default non-elevated Install failed: %v", err)
	}
	if slices.Contains(ps.writes, "hklm") {
		t.Fatalf("default Install must not write hklm PATH, writes=%v", ps.writes)
	}
	if err := mgr.Uninstall(); err != nil {
		t.Fatalf("default Uninstall failed: %v", err)
	}

	ps2 := newFakePathStore()
	mgr2, homeDir2 := newE2TestManager(t, "windows", ps2)
	mgr2.IsElevated = func() bool { return false }
	_, err := mgr2.Install(InstallOptions{ConfirmOwner: true, NoProfile: true, ElevatedPath: true})
	if err == nil {
		t.Fatalf("expected error when ElevatedPath=true without elevation")
	}
	var ie *Error
	if !errors.As(err, &ie) || ie.Code != ErrElevationRequired {
		t.Fatalf("expected %s, got: %v", ErrElevationRequired, err)
	}
	if !strings.Contains(strings.ToLower(ie.Message), "administrator") && !strings.Contains(strings.ToLower(ie.Message), "elevated") {
		t.Fatalf("expected remediation message mentioning elevated/Administrator, got: %q", ie.Message)
	}
	if len(ps2.writes) != 0 {
		t.Fatalf("non-elevated --elevated-path must not write PATH, writes=%v", ps2.writes)
	}
	if _, statErr := os.Stat(filepath.Join(homeDir2, "shell-harness.json")); !os.IsNotExist(statErr) {
		t.Fatalf("non-elevated --elevated-path must not leave manifest")
	}
	_ = homeDir

	ps3 := newFakePathStore()
	mgr3, homeDir3 := newE2TestManager(t, "windows", ps3)
	mgr3.IsElevated = func() bool { return true }
	mf, err := mgr3.Install(InstallOptions{ConfirmOwner: true, NoProfile: true, ElevatedPath: true})
	if err != nil {
		t.Fatalf("elevated Install failed: %v", err)
	}
	if mf.WindowsSystemPath == nil || !strings.Contains(ps3.vals["hklm"], mf.ShimsDir) {
		t.Fatalf("expected hklm PATH updated, backup=%v val=%q", mf.WindowsSystemPath, ps3.vals["hklm"])
	}

	mgr3.IsElevated = func() bool { return false }
	err = mgr3.UninstallWithOptions(UninstallOptions{ElevatedPath: true})
	if !errors.As(err, &ie) || ie.Code != ErrElevationRequired {
		t.Fatalf("expected %s on non-elevated uninstall --elevated-path, got: %v", ErrElevationRequired, err)
	}
	if _, statErr := os.Stat(filepath.Join(homeDir3, "shell-harness.json")); statErr != nil {
		t.Fatalf("non-elevated uninstall --elevated-path should leave manifest intact: %v", statErr)
	}

	mgr3.IsElevated = func() bool { return true }
	if err := mgr3.UninstallWithOptions(UninstallOptions{ElevatedPath: true}); err != nil {
		t.Fatalf("elevated uninstall --elevated-path failed: %v", err)
	}
	if ps3.vals["hklm"] != `C:\Windows\System32` {
		t.Fatalf("expected hklm restored, got %q", ps3.vals["hklm"])
	}
	if _, statErr := os.Stat(filepath.Join(homeDir3, "shell-harness.json")); !os.IsNotExist(statErr) {
		t.Fatalf("expected manifest removed after elevated uninstall")
	}

	ps4 := newFakePathStore()
	ps4.failErr = os.ErrPermission
	mgr4, _ := newE2TestManager(t, "windows", ps4)
	mgr4.IsElevated = func() bool { return true }
	_, err = mgr4.Install(InstallOptions{ConfirmOwner: true, NoProfile: true, ElevatedPath: true})
	if !errors.As(err, &ie) || ie.Code != ErrElevationRequired {
		t.Fatalf("expected %s on permission error writing hklm, got: %v", ErrElevationRequired, err)
	}
}

func TestRefreshShimsSyncsExtraToolsManifest(t *testing.T) {
	mgr, _ := newE2TestManager(t, "linux", nil)
	mgr.ExtraTools = []string{"unzip", "tar"}

	mf, err := mgr.Install(InstallOptions{ConfirmOwner: true, NoProfile: true})
	if err != nil {
		t.Fatalf("Install failed: %v", err)
	}
	if !slices.Contains(mf.Shims, "unzip") || !slices.Contains(mf.Shims, "tar") {
		t.Fatalf("expected initial manifest to include unzip and tar, got %v", mf.Shims)
	}

	// Add 7z and remove tar; RefreshShims must sync mf.Shims and remove stale tar shim.
	mgr.ExtraTools = []string{"unzip", "7z"}
	ref, err := mgr.RefreshShims()
	if err != nil {
		t.Fatalf("RefreshShims failed: %v", err)
	}
	if !slices.Contains(ref.Updated, "7z") || !slices.Contains(ref.Updated, "unzip") {
		t.Fatalf("expected RefreshShims to update 7z and unzip, got %v", ref.Updated)
	}
	if _, err := os.Lstat(filepath.Join(mf.ShimsDir, "tar")); !os.IsNotExist(err) {
		t.Fatalf("expected stale shim tar to be removed, stat err=%v", err)
	}
	if _, err := os.Lstat(filepath.Join(mf.ShimsDir, "7z")); err != nil {
		t.Fatalf("expected new shim 7z to exist: %v", err)
	}
	st, err := mgr.Status()
	if err != nil {
		t.Fatalf("Status failed: %v", err)
	}
	if slices.Contains(st.Shims, "tar") {
		t.Fatalf("expected stale tool tar removed from manifest shims, got %v", st.Shims)
	}
	if !slices.Contains(st.Shims, "7z") || !slices.Contains(st.Shims, "unzip") {
		t.Fatalf("expected manifest shims to include 7z and unzip, got %v", st.Shims)
	}
}
