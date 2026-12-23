package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveRelaunchBinaryPath(t *testing.T) {
	t.Run("strips_lowercase_old_suffix_when_target_exists", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "delivery-gate-desktop.exe")
		renamed := target + ".old"
		if err := os.WriteFile(target, []byte("new"), 0o700); err != nil {
			t.Fatalf("write target: %v", err)
		}
		if got := resolveRelaunchBinaryPath(renamed); got != target {
			t.Fatalf("resolveRelaunchBinaryPath(%q) = %q, want %q", renamed, got, target)
		}
	})

	t.Run("strips_uppercase_OLD_suffix_when_target_exists", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "delivery-gate-desktop.exe")
		renamed := target + ".OLD"
		if err := os.WriteFile(target, []byte("new"), 0o700); err != nil {
			t.Fatalf("write target: %v", err)
		}
		if got := resolveRelaunchBinaryPath(renamed); got != target {
			t.Fatalf("resolveRelaunchBinaryPath(%q) = %q, want %q", renamed, got, target)
		}
	})

	t.Run("returns_original_when_target_missing", func(t *testing.T) {
		dir := t.TempDir()
		renamed := filepath.Join(dir, "delivery-gate-desktop.exe.old")
		if got := resolveRelaunchBinaryPath(renamed); got != renamed {
			t.Fatalf("resolveRelaunchBinaryPath(%q) = %q, want original path unchanged", renamed, got)
		}
	})

	t.Run("returns_original_when_no_old_suffix", func(t *testing.T) {
		dir := t.TempDir()
		target := filepath.Join(dir, "delivery-gate-desktop.exe")
		if err := os.WriteFile(target, []byte("bin"), 0o700); err != nil {
			t.Fatalf("write target: %v", err)
		}
		if got := resolveRelaunchBinaryPath(target); got != target {
			t.Fatalf("resolveRelaunchBinaryPath(%q) = %q, want %q", target, got, target)
		}
	})
}
