//go:build windows

package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

const createShortcutScript = `$ErrorActionPreference = 'Stop'
$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($env:DG_SHORTCUT_PATH)
$shortcut.TargetPath = $env:DG_TARGET_PATH
$shortcut.WorkingDirectory = $env:DG_WORKING_DIR
$shortcut.Description = $env:DG_DESCRIPTION
$shortcut.IconLocation = "$env:DG_TARGET_PATH,0"
$shortcut.Save()
`

func resolveAppDataDir() (string, error) {
	if dir := strings.TrimSpace(os.Getenv("APPDATA")); dir != "" {
		return dir, nil
	}
	return os.UserConfigDir()
}

func installStartMenuShortcut(exePath string) (string, error) {
	appDataDir, err := resolveAppDataDir()
	if err != nil {
		return "", fmt.Errorf("resolve APPDATA directory: %w", err)
	}
	lnkPath, err := startMenuShortcutPath(appDataDir)
	if err != nil {
		return "", err
	}
	target := strings.TrimSpace(exePath)
	if target == "" {
		target, err = os.Executable()
		if err != nil {
			return "", fmt.Errorf("resolve executable path: %w", err)
		}
	}
	target, err = filepath.Abs(target)
	if err != nil {
		return "", fmt.Errorf("resolve absolute executable path: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(lnkPath), 0o755); err != nil {
		return "", fmt.Errorf("create Start Menu directory: %w", err)
	}
	cmd := exec.Command(
		"powershell.exe",
		"-NoProfile",
		"-NonInteractive",
		"-ExecutionPolicy", "Bypass",
		"-Command", createShortcutScript,
	)
	cmd.Env = append(os.Environ(),
		"DG_SHORTCUT_PATH="+lnkPath,
		"DG_TARGET_PATH="+target,
		"DG_WORKING_DIR="+filepath.Dir(target),
		"DG_DESCRIPTION=Delivery Gate Control Plane",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		msg := strings.TrimSpace(string(out))
		if msg != "" {
			return "", fmt.Errorf("create Start Menu shortcut: %w: %s", err, msg)
		}
		return "", fmt.Errorf("create Start Menu shortcut: %w", err)
	}
	return lnkPath, nil
}

func removeStartMenuShortcut() (string, error) {
	appDataDir, err := resolveAppDataDir()
	if err != nil {
		return "", fmt.Errorf("resolve APPDATA directory: %w", err)
	}
	lnkPath, err := startMenuShortcutPath(appDataDir)
	if err != nil {
		return "", err
	}
	if err := os.Remove(lnkPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("remove Start Menu shortcut: %w", err)
	}
	return lnkPath, nil
}
