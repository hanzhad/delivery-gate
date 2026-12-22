//go:build windows

package runtime

import (
	"os/exec"
	"syscall"
)

const createNoWindow uint32 = 0x08000000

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
