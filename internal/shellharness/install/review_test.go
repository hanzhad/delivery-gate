package install

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestInstallWindowsIdempotentRestoresOriginalPath(t *testing.T) {
	mgr, _, _ := newTestManager(t)
	mgr.GOOS = "windows"
	store := newMemPathStore()
	origHKCU := store.vals["hkcu"]
	origHKLM := store.vals["hklm"]
	mgr.PathStore = store

	if _, err := mgr.Install(InstallOptions{ConfirmOwner: true, NoProfile: true, SystemPath: true}); err != nil {
		t.Fatalf("first Install: %v", err)
	}
	if _, err := mgr.Install(InstallOptions{ConfirmOwner: true, NoProfile: true, SystemPath: true}); err != nil {
		t.Fatalf("second Install: %v", err)
	}
	if err := mgr.Uninstall(); err != nil {
		t.Fatalf("Uninstall: %v", err)
	}
	if store.vals["hkcu"] != origHKCU {
		t.Fatalf("HKCU = %q, want %q", store.vals["hkcu"], origHKCU)
	}
	if store.vals["hklm"] != origHKLM {
		t.Fatalf("HKLM = %q, want %q", store.vals["hklm"], origHKLM)
	}
}

func TestRefreshShimsRestoresOldShimOnSecondRenameFailure(t *testing.T) {
	mgr, _, _ := newTestManager(t)
	if _, err := mgr.Install(InstallOptions{ConfirmOwner: true, NoProfile: true}); err != nil {
		t.Fatalf("Install: %v", err)
	}
	gitShim := mgr.shimPath(filepath.Join(mgr.HomeDir, "shims"), "git")
	origData, err := os.ReadFile(gitShim)
	if err != nil {
		t.Fatalf("read original git shim: %v", err)
	}

	tmpToDst := 0
	mgr.Faults = &FaultInjector{
		ReplaceFn: func(oldPath, newPath string) error {
			if strings.HasPrefix(filepath.Base(oldPath), "git") && strings.HasSuffix(oldPath, ".tmp") && !strings.HasSuffix(newPath, ".old") {
				tmpToDst++
				return errors.New("busy")
			}
			return os.Rename(oldPath, newPath)
		},
	}

	res, err := mgr.RefreshShims()
	if err != nil {
		t.Fatalf("RefreshShims: %v", err)
	}
	if !slices.Contains(res.Stale, "git") {
		t.Fatalf("expected git in stale list, got %#v", res.Stale)
	}
	afterData, err := os.ReadFile(gitShim)
	if err != nil {
		t.Fatalf("git shim missing after failed rotation: %v", err)
	}
	if string(afterData) != string(origData) {
		t.Fatalf("git shim content changed after rollback: got %q want %q", afterData, origData)
	}
	if tmpToDst < 2 {
		t.Fatalf("expected retry tmp->dst attempt, got %d", tmpToDst)
	}
}

func TestRefreshShimsClearsStaleWarningOnRecovery(t *testing.T) {
	mgr, _, _ := newTestManager(t)
	if _, err := mgr.Install(InstallOptions{ConfirmOwner: true, NoProfile: true}); err != nil {
		t.Fatalf("Install: %v", err)
	}
	mgr.Faults = &FaultInjector{
		ReplaceFn: func(oldPath, newPath string) error {
			if strings.HasPrefix(filepath.Base(oldPath), "git") || strings.HasPrefix(filepath.Base(newPath), "git") {
				return os.ErrPermission
			}
			return os.Rename(oldPath, newPath)
		},
	}
	if _, err := mgr.RefreshShims(); err != nil {
		t.Fatalf("failing RefreshShims: %v", err)
	}
	st1, err := mgr.Status()
	if err != nil {
		t.Fatalf("Status while stale: %v", err)
	}
	if !st1.Stale || !slices.Contains(st1.Warnings, WarnShimsStale) {
		t.Fatalf("expected stale warning, got %#v", st1)
	}

	mgr.Faults = nil
	res, err := mgr.RefreshShims()
	if err != nil {
		t.Fatalf("recovery RefreshShims: %v", err)
	}
	if len(res.Stale) != 0 {
		t.Fatalf("expected no stale shims, got %#v", res.Stale)
	}
	st2, err := mgr.Status()
	if err != nil {
		t.Fatalf("Status after recovery: %v", err)
	}
	if st2.Stale || slices.Contains(st2.Warnings, WarnShimsStale) {
		t.Fatalf("expected stale warning cleared, got %#v", st2)
	}
}