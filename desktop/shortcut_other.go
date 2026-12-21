//go:build !windows

package main

import "errors"

var errShortcutsWindowsOnly = errors.New("Start Menu shortcuts are only supported on Windows")

func installStartMenuShortcut(_ string) (string, error) {
	return "", errShortcutsWindowsOnly
}

func removeStartMenuShortcut() (string, error) {
	return "", errShortcutsWindowsOnly
}
