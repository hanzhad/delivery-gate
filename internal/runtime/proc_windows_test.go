//go:build windows

package runtime

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

const createNoWindowFlag uint32 = 0x08000000

func TestConfigureSubprocessWindowsAttributes(t *testing.T) {
	t.Parallel()

	// Must not panic on nil command.
	configureSubprocess(nil)

	cmd := exec.Command("cmd.exe", "/c", "echo", "ok")
	configureSubprocess(cmd)

	if cmd.SysProcAttr == nil {
		t.Fatal("expected cmd.SysProcAttr to be non-nil on Windows")
	}
	if !cmd.SysProcAttr.HideWindow {
		t.Errorf("expected cmd.SysProcAttr.HideWindow == true, got false")
	}
	if cmd.SysProcAttr.CreationFlags&createNoWindowFlag == 0 {
		t.Errorf("expected cmd.SysProcAttr.CreationFlags to include 0x08000000, got 0x%x", cmd.SysProcAttr.CreationFlags)
	}
}

func TestIsFileLockErrorWindows(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		err  error
		want bool
	}{
		{name: "nil", err: nil, want: false},
		{name: "not exist", err: os.ErrNotExist, want: false},
		{name: "permission", err: os.ErrPermission, want: true},
		{name: "sharing violation", err: syscall.Errno(32), want: true},
		{name: "lock violation", err: syscall.Errno(33), want: true},
		{name: "wrapped sharing violation", err: fmt.Errorf("rename: %w", syscall.Errno(32)), want: true},
		{name: "wrapped lock violation", err: fmt.Errorf("rename: %w", syscall.Errno(33)), want: true},
	}
	for _, tc := range cases {
		if got := isFileLockError(tc.err); got != tc.want {
			t.Errorf("isFileLockError(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestReplaceFileWindowsSafeRotatesOnSharingViolation(t *testing.T) {
	tmp := t.TempDir()
	t.Cleanup(func() { _ = ClearReadonlyTree(tmp) })

	src := filepath.Join(tmp, "new.exe")
	dst := filepath.Join(tmp, "app.exe")
	if err := os.WriteFile(src, []byte("v2-binary"), 0o700); err != nil {
		t.Fatalf("write src: %v", err)
	}
	if err := os.WriteFile(dst, []byte("v1-binary"), 0o700); err != nil {
		t.Fatalf("write dst: %v", err)
	}

	injected := false
	replaceFn := func(oldPath, newPath string) error {
		if !injected && newPath == dst && oldPath != dst {
			injected = true
			return &os.LinkError{Op: "rename", Old: oldPath, New: newPath, Err: syscall.Errno(32)}
		}
		return os.Rename(oldPath, newPath)
	}

	if err := replaceFileWindowsSafe(src, dst, replaceFn); err != nil {
		t.Fatalf("replaceFileWindowsSafe: %v", err)
	}
	if !injected {
		t.Fatal("expected sharing violation to be injected")
	}

	gotDst, err := os.ReadFile(dst)
	if err != nil || string(gotDst) != "v2-binary" {
		t.Fatalf("dst content = (%q, %v), want v2-binary", string(gotDst), err)
	}

	entries, err := os.ReadDir(tmp)
	if err != nil {
		t.Fatalf("readdir tmp: %v", err)
	}
	foundOld := false
	for _, ent := range entries {
		if strings.HasPrefix(ent.Name(), "app.exe") && strings.HasSuffix(ent.Name(), ".old") {
			b, rerr := os.ReadFile(filepath.Join(tmp, ent.Name()))
			if rerr == nil && string(b) == "v1-binary" {
				foundOld = true
				break
			}
		}
	}
	if !foundOld {
		t.Errorf("expected rotated .old backup containing v1-binary in %s", tmp)
	}
}

func TestIsProcessAliveOSWindows(t *testing.T) {
	if !isProcessAliveOS(os.Getpid()) {
		t.Fatalf("current PID should be reported alive")
	}
	if isOpenProcessAliveErr(errInvalidParameter) {
		t.Fatalf("ERROR_INVALID_PARAMETER (87) should be treated as dead")
	}
	if !isOpenProcessAliveErr(syscall.ERROR_ACCESS_DENIED) {
		t.Fatalf("ERROR_ACCESS_DENIED (5) should be treated as alive")
	}
	if !isOpenProcessAliveErr(syscall.Errno(1)) {
		t.Fatalf("unexpected OpenProcess error should conservatively be treated as alive")
	}
}
