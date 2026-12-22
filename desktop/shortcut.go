package main

import (
	"errors"
	"path/filepath"
	"strings"
)

const shortcutFileName = "Delivery Gate.lnk"

// startMenuShortcutPath builds the Windows Start Menu shortcut path under
// the given APPDATA directory.
func startMenuShortcutPath(appDataDir string) (string, error) {
	base := strings.TrimSpace(appDataDir)
	if base == "" {
		return "", errors.New("APPDATA directory is empty")
	}
	return filepath.Join(base, "Microsoft", "Windows", "Start Menu", "Programs", shortcutFileName), nil
}
