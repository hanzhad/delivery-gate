//go:build !windows

package runtime

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

// configureSubprocess is a no-op on non-Windows platforms.
func configureSubprocess(cmd *exec.Cmd) {}

// isFileLockError reports whether err indicates a permission error on non-Windows platforms.
func isFileLockError(err error) bool {
	return errors.Is(err, os.ErrPermission)
}

// isProcessAliveOS checks whether pid is still running using kill(pid, 0).
func isProcessAliveOS(pid int) bool {
	err := syscall.Kill(pid, 0)
	return err == nil || errors.Is(err, syscall.EPERM)
}
