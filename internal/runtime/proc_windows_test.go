//go:build windows

package runtime

import (
	"os/exec"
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
