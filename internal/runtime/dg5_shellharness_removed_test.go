package runtime

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDG5ShellHarnessRemoved(t *testing.T) {
	repoRoot := filepath.Join("..", "..")

	t.Run("internal/shellharness directory does not exist", func(t *testing.T) {
		dir := filepath.Join(repoRoot, "internal", "shellharness")
		if _, err := os.Stat(dir); err == nil {
			t.Fatalf("%s must not exist", dir)
		} else if !os.IsNotExist(err) {
			t.Fatalf("stat %s: %v", dir, err)
		}
	})

	forbidden := []string{
		"internal/shellharness",
		"TryMulticall",
		"ShellHarness",
	}
	files := []string{
		filepath.Join("cmd", "delivery-gate", "main.go"),
		filepath.Join("internal", "runtime", "cli_dispatch.go"),
	}
	for _, rel := range files {
		rel := rel
		t.Run(filepath.ToSlash(rel)+" has no shellharness references", func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join(repoRoot, rel))
			if err != nil {
				t.Fatalf("read %s: %v", rel, err)
			}
			content := string(data)
			for _, tok := range forbidden {
				if strings.Contains(content, tok) {
					t.Errorf("%s must not reference %q", filepath.ToSlash(rel), tok)
				}
			}
		})
	}
}
