package main

import (
	"path/filepath"
	"testing"
)

func TestStartMenuShortcutPathValid(t *testing.T) {
	appDataDir := filepath.Join(t.TempDir(), "AppData", "Roaming")

	got, err := startMenuShortcutPath(appDataDir)
	if err != nil {
		t.Fatalf("startMenuShortcutPath(%q) returned unexpected error: %v", appDataDir, err)
	}

	want := filepath.Join(appDataDir, "Microsoft", "Windows", "Start Menu", "Programs", "Delivery Gate.lnk")
	if got != want {
		t.Fatalf("startMenuShortcutPath(%q) = %q, want %q", appDataDir, got, want)
	}
}

func TestStartMenuShortcutPathRejectsEmpty(t *testing.T) {
	cases := []struct {
		name       string
		appDataDir string
	}{
		{name: "empty_string", appDataDir: ""},
		{name: "whitespace_only", appDataDir: "   \t\n  "},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := startMenuShortcutPath(tc.appDataDir)
			if err == nil {
				t.Fatalf("startMenuShortcutPath(%q) expected error, got path %q", tc.appDataDir, got)
			}
			if got != "" {
				t.Fatalf("startMenuShortcutPath(%q) expected empty path on error, got %q", tc.appDataDir, got)
			}
		})
	}
}
