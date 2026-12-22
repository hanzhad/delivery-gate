//go:build windows

package runtime

import (
	"errors"
	"os"
	"os/exec"
	"syscall"
)

const (
	createNoWindow      uint32        = 0x08000000
	errSharingViolation syscall.Errno = 32
	errLockViolation    syscall.Errno = 33
)

// configureSubprocess suppresses console windows for child processes on Windows.
func configureSubprocess(cmd *exec.Cmd) {
	if cmd == nil {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.HideWindow = true
	cmd.SysProcAttr.CreationFlags |= createNoWindow
}

// isFileLockError reports whether err indicates a permission or Windows file-lock conflict.
func isFileLockError(err error) bool {
	return errors.Is(err, os.ErrPermission) ||
		errors.Is(err, errSharingViolation) ||
		errors.Is(err, errLockViolation)
}
