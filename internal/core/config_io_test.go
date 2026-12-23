package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSaveAndReadConfigJSONAtomic(t *testing.T) {
	root := t.TempDir()
	payload := map[string]any{
		"version":          4,
		"kind":             "repo",
		"repo":             "acme/example",
	}

	if err := SaveConfigJSON(root, payload); err != nil {
		t.Fatalf("SaveConfigJSON failed: %v", err)
	}

	dgDir := filepath.Join(root, ".delivery-gate")
	gitignoreBytes, err := os.ReadFile(filepath.Join(dgDir, ".gitignore"))
	if err != nil {
		t.Fatalf("read .gitignore: %v", err)
	}
	if !strings.Contains(string(gitignoreBytes), "config.local.json") {
		t.Errorf(".gitignore = %q, want entry containing %q", string(gitignoreBytes), "config.local.json")
	}
	if !strings.Contains(string(gitignoreBytes), "overrides.json") {
		t.Errorf(".gitignore = %q, want entry containing %q", string(gitignoreBytes), "overrides.json")
	}

	cfgPath := filepath.Join(dgDir, "config.json")
	got, err := ReadConfigJSON(cfgPath, "CONFIG_ERROR")
	if err != nil {
		t.Fatalf("ReadConfigJSON failed: %v", err)
	}
	if got["repo"] != "acme/example" || got["kind"] != "repo" {
		t.Errorf("ReadConfigJSON returned unexpected payload: %v", got)
	}

	// Verify no leftover temporary files remain in .delivery-gate.
	entries, err := os.ReadDir(dgDir)
	if err != nil {
		t.Fatalf("ReadDir .delivery-gate: %v", err)
	}
	for _, entry := range entries {
		if strings.HasPrefix(entry.Name(), ".tmp-") {
			t.Errorf("unexpected leftover temp file: %s", entry.Name())
		}
	}

	// Overwrite existing config atomically.
	payload["default_branch"] = "develop"
	if err := SaveConfigJSON(root, payload); err != nil {
		t.Fatalf("second SaveConfigJSON failed: %v", err)
	}
	got2, err := ReadConfigJSON(cfgPath, "CONFIG_ERROR")
	if err != nil {
		t.Fatalf("second ReadConfigJSON failed: %v", err)
	}
	if got2["default_branch"] != "develop" {
		t.Errorf("default_branch = %v, want develop", got2["default_branch"])
	}
}

func TestReadConfigJSONErrors(t *testing.T) {
	root := t.TempDir()
	_, err := ReadConfigJSON(filepath.Join(root, "missing.json"), "CONFIG_ERROR")
	assertConfigErr(t, err, "CONFIG_ERROR")

	badJSON := filepath.Join(root, "bad.json")
	if err := os.WriteFile(badJSON, []byte("{not json"), 0o600); err != nil {
		t.Fatalf("write bad.json: %v", err)
	}
	_, err = ReadConfigJSON(badJSON, "CONFIG_ERROR")
	assertConfigErr(t, err, "CONFIG_ERROR")

	arrayJSON := filepath.Join(root, "array.json")
	if err := os.WriteFile(arrayJSON, []byte("[1, 2, 3]"), 0o600); err != nil {
		t.Fatalf("write array.json: %v", err)
	}
	_, err = ReadConfigJSON(arrayJSON, "CONFIG_ERROR")
	assertConfigErr(t, err, "CONFIG_ERROR")
}

func TestFindProjectRoot(t *testing.T) {
	root := t.TempDir()
	if err := SaveConfigJSON(root, map[string]any{"version": 4}); err != nil {
		t.Fatalf("SaveConfigJSON failed: %v", err)
	}

	nestedDir := filepath.Join(root, "a", "b", "c")
	if err := os.MkdirAll(nestedDir, 0o755); err != nil {
		t.Fatalf("MkdirAll nested: %v", err)
	}
	nestedFile := filepath.Join(nestedDir, "sample.txt")
	if err := os.WriteFile(nestedFile, []byte("ok"), 0o600); err != nil {
		t.Fatalf("write sample.txt: %v", err)
	}

	foundDir, ok := FindProjectRoot(nestedDir)
	if !ok || foundDir != root {
		t.Errorf("FindProjectRoot(nestedDir) = (%q, %v), want (%q, true)", foundDir, ok, root)
	}

	foundFile, ok := FindProjectRoot(nestedFile)
	if !ok || foundFile != root {
		t.Errorf("FindProjectRoot(nestedFile) = (%q, %v), want (%q, true)", foundFile, ok, root)
	}

	emptyRoot := t.TempDir()
	if got, ok := FindProjectRoot(emptyRoot); ok {
		t.Errorf("FindProjectRoot(emptyRoot) = (%q, true), want (_, false)", got)
	}
}

func TestCheckConfigSymlinks(t *testing.T) {
	root := t.TempDir()
	if isPathLink(root) {
		t.Fatalf("temp dir unexpectedly detected as link: %s", root)
	}
	if isPathLink(filepath.Join(root, "does-not-exist")) {
		t.Fatalf("missing path unexpectedly detected as link")
	}

	cfgPath, err := checkConfigSymlinks(root, "CONFIG_ERROR")
	if err != nil {
		t.Fatalf("checkConfigSymlinks clean root failed: %v", err)
	}
	wantCfg := filepath.Join(root, ".delivery-gate", "config.json")
	if cfgPath != wantCfg {
		t.Errorf("checkConfigSymlinks path = %q, want %q", cfgPath, wantCfg)
	}

	// Symlink config.json rejection.
	symRoot := filepath.Join(root, "sym-cfg")
	dgDir := filepath.Join(symRoot, ".delivery-gate")
	if err := os.MkdirAll(dgDir, 0o755); err != nil {
		t.Fatalf("MkdirAll sym-cfg: %v", err)
	}
	targetFile := filepath.Join(root, "target.json")
	if err := os.WriteFile(targetFile, []byte(`{"version":4}`), 0o600); err != nil {
		t.Fatalf("write target.json: %v", err)
	}
	if err := os.Symlink(targetFile, filepath.Join(dgDir, "config.json")); err == nil {
		if !isPathLink(filepath.Join(dgDir, "config.json")) {
			t.Errorf("isPathLink returned false for symlinked config.json")
		}
		_, err := checkConfigSymlinks(symRoot, "CONFIG_ERROR")
		assertConfigErr(t, err, "CONFIG_ERROR")
		err = SaveConfigJSON(symRoot, map[string]any{"version": 4})
		assertConfigErr(t, err, "CONFIG_ERROR")
	}

	// Symlink .delivery-gate directory rejection.
	symDirRoot := filepath.Join(root, "sym-dir")
	realDir := filepath.Join(root, "real-dg")
	if err := os.MkdirAll(symDirRoot, 0o755); err != nil {
		t.Fatalf("MkdirAll sym-dir: %v", err)
	}
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatalf("MkdirAll real-dg: %v", err)
	}
	if err := os.Symlink(realDir, filepath.Join(symDirRoot, ".delivery-gate")); err == nil {
		_, err := checkConfigSymlinks(symDirRoot, "CONFIG_ERROR")
		assertConfigErr(t, err, "CONFIG_ERROR")
		if found, ok := FindProjectRoot(symDirRoot); !ok || found != symDirRoot {
			t.Errorf("FindProjectRoot on symlinked .delivery-gate = (%q, %v), want (%q, true)", found, ok, symDirRoot)
		}
	}
}
