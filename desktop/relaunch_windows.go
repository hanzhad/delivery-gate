//go:build windows

package main

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"syscall"

	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"
)

func relaunchDesktop(appCtx context.Context, exePath string) error {
	if appCtx == nil {
		return errors.New("desktop window context is not ready")
	}
	target := resolveRelaunchBinaryPath(exePath)
	cmd := exec.Command(
		"powershell.exe",
		"-NoProfile",
		"-NonInteractive",
		"-WindowStyle", "Hidden",
		"-Command", "Start-Sleep -Milliseconds 900; Start-Process -FilePath $env:DG_RELAUNCH_EXE",
	)
	cmd.Env = append(os.Environ(), "DG_RELAUNCH_EXE="+target)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000,
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	wailsruntime.Quit(appCtx)
	return nil
}

func newRelaunchFn(host *desktopHost) func() error {
	return func() error {
		exePath, err := os.Executable()
		if err != nil {
			return err
		}
		return relaunchDesktop(host.getContext(), exePath)
	}
}