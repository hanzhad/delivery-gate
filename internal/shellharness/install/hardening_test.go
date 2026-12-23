//go:build !windows

package install

import (
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
)

func assertBinaryExecutable(t *testing.T, binPath, step string) {
	t.Helper()
	info, err := os.Stat(binPath)
	if err != nil {
		t.Fatalf("%s: stat binary: %v", step, err)
	}
	if info.Mode()&0o111 == 0 {
		t.Fatalf("%s: binary lost execute bits: mode=%#o", step, info.Mode().Perm())
	}
}

func TestPOSIXSymlinkRetainsBinaryExecBit(t *testing.T) {
	mgr, _, _ := newTestManager(t)
	mgr.GOOS = "linux"

	if err := os.Chmod(mgr.BinaryPath, 0o755); err != nil {
		t.Fatalf("chmod binary: %v", err)
	}

	if _, err := mgr.Install(InstallOptions{ConfirmOwner: true}); err != nil {
		t.Fatalf("first install: %v", err)
	}
	assertBinaryExecutable(t, mgr.BinaryPath, "after first install")

	if _, err := mgr.Install(InstallOptions{ConfirmOwner: true}); err != nil {
		t.Fatalf("second install: %v", err)
	}
	assertBinaryExecutable(t, mgr.BinaryPath, "after second install")

	if _, err := mgr.RefreshShims(); err != nil {
		t.Fatalf("refresh shims: %v", err)
	}
	assertBinaryExecutable(t, mgr.BinaryPath, "after refresh shims")

	if err := mgr.Uninstall(); err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	assertBinaryExecutable(t, mgr.BinaryPath, "after uninstall")
}

func TestRefreshShimsRestoreFailureSurfacesWarning(t *testing.T) {
	mgr, _, _ := newTestManager(t)
	mgr.GOOS = "linux"

	mf, err := mgr.Install(InstallOptions{ConfirmOwner: true})
	if err != nil {
		t.Fatalf("install: %v", err)
	}

	const tool = "git"
	dst := mgr.shimPath(mf.ShimsDir, tool)
	tmp, old := dst+".tmp", dst+".old"

	mgr.Faults = &FaultInjector{
		ReplaceFn: func(oldPath, newPath string) error {
			switch {
			case oldPath == tmp && newPath == dst:
				return errors.New("replace tmp->dst blocked")
			case oldPath == dst && newPath == old:
				return os.Rename(oldPath, newPath)
			case oldPath == old && newPath == dst:
				return errors.New("restore old->dst failed")
			default:
				return os.Rename(oldPath, newPath)
			}
		},
	}

	res, err := mgr.RefreshShims()
	if err != nil {
		t.Fatalf("refresh shims: %v", err)
	}

	wantWarn := "SHIM_RESTORE_FAILED:" + tool
	hasWarn := func(warnings []string) bool {
		return slices.ContainsFunc(warnings, func(w string) bool {
			return strings.Contains(w, wantWarn)
		})
	}

	if !hasWarn(res.Warnings) {
		t.Fatalf("RefreshShims warnings missing %q: %v", wantWarn, res.Warnings)
	}

	st, err := mgr.Status()
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	if !hasWarn(st.Warnings) {
		t.Fatalf("Status warnings missing %q: %v", wantWarn, st.Warnings)
	}
}