package runtime

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSafeIdentifierAndRelPath(t *testing.T) {
	id, err := SafeIdentifier("valid-app_1.0")
	if err != nil || id != "valid-app_1.0" {
		t.Fatalf("expected valid id, got %q, err=%v", id, err)
	}
	if _, err := SafeIdentifier("../escape"); err == nil {
		t.Fatalf("expected error for traversal id")
	}
	rel, err := SafeRelPath("apps/demo/README.md")
	if err != nil || rel != "apps/demo/README.md" {
		t.Fatalf("expected valid rel path, got %q, err=%v", rel, err)
	}
	if _, err := SafeRelPath("../secret.txt"); err == nil {
		t.Fatalf("expected error for traversal rel path")
	}
	if _, err := SafeRelPath("/etc/passwd"); err == nil {
		t.Fatalf("expected error for absolute rel path")
	}
}

func TestLoadCatalogIndexAndReadDoc(t *testing.T) {
	home := t.TempDir()
	idxPayload := map[string]any{
		"schema": 1,
		"apps": map[string]any{
			"demo-app": map[string]any{
				"name":    "demo-app",
				"version": "1.0.0",
				"readme":  "apps/demo-app/README.md",
			},
		},
	}
	idxBytes, _ := json.Marshal(idxPayload)
	netCfg := MarketplaceNet{
		OfficialIndexURL: "https://catalog.example/index.json",
		HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
			switch rawURL {
			case "https://catalog.example/index.json":
				return idxBytes, nil
			case "https://catalog.example/apps/demo-app/README.md":
				return []byte("# Demo App\n"), nil
			default:
				return nil, mktErr("NOT_FOUND", "missing "+rawURL, nil)
			}
		},
	}

	idx, err := LoadCatalogIndex(home, "official", netCfg)
	if err != nil {
		t.Fatalf("LoadCatalogIndex official failed: %v", err)
	}
	apps, _ := idx["apps"].(map[string]any)
	if _, ok := apps["demo-app"]; !ok {
		t.Fatalf("expected demo-app in official index")
	}

	doc, err := ReadCatalogDoc(home, "official", "apps/demo-app/README.md", netCfg)
	if err != nil || !strings.Contains(string(doc), "# Demo App") {
		t.Fatalf("ReadCatalogDoc official failed: doc=%q err=%v", string(doc), err)
	}

	// Local app doc read
	localAppDir := filepath.Join(home, "apps", "local-one")
	if err := os.MkdirAll(localAppDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localAppDir, "README.md"), []byte("# Local One\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	localDoc, err := ReadCatalogDoc(home, "local", "local-one/README.md", netCfg)
	if err != nil || !strings.Contains(string(localDoc), "# Local One") {
		t.Fatalf("ReadCatalogDoc local failed: doc=%q err=%v", string(localDoc), err)
	}
	prefixedAppDoc, err := ReadCatalogDoc(home, "local", "apps/local-one/README.md", netCfg)
	if err != nil || !strings.Contains(string(prefixedAppDoc), "# Local One") {
		t.Fatalf("ReadCatalogDoc local apps/ prefix failed: doc=%q err=%v", string(prefixedAppDoc), err)
	}

	localPresetDir := filepath.Join(home, "presets", "local", "team-strict")
	if err := os.MkdirAll(localPresetDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(localPresetDir, "AGENTS.md"), []byte("# Local Preset Guidance\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	presetDoc, err := ReadCatalogDoc(home, "local", "presets/team-strict/AGENTS.md", netCfg)
	if err != nil || !strings.Contains(string(presetDoc), "# Local Preset Guidance") {
		t.Fatalf("ReadCatalogDoc local presets/ prefix failed: doc=%q err=%v", string(presetDoc), err)
	}

	for _, bad := range []string{"../escape.md", "apps/../escape.md", "presets/../escape.md", "presets/team-strict/../../escape.md"} {
		if _, err := ReadCatalogDoc(home, "local", bad, netCfg); err == nil {
			t.Fatalf("expected traversal rejection for local doc %q", bad)
		}
	}
}

func TestRunDiffCheckHelper(t *testing.T) {
	fakeDiff := strings.Join([]string{
		"diff --git a/internal/foo.go b/internal/foo.go",
		"--- a/internal/foo.go",
		"+++ b/internal/foo.go",
		"@@ -0,0 +1,2 @@",
		"+package foo",
		"+func Bar() {}",
		"diff --git a/internal/foo_test.go b/internal/foo_test.go",
		"--- a/internal/foo_test.go",
		"+++ b/internal/foo_test.go",
		"@@ -0,0 +1,1 @@",
		"+package foo",
		"diff --git a/README.md b/README.md",
		"--- a/README.md",
		"+++ b/README.md",
		"@@ -0,0 +1,1 @@",
		"+# Docs",
	}, "\n") + "\n"

	res, err := RunDiffCheck(DiffCheckOptions{
		Cwd:     ".",
		GitDiff: func(_, _ string) (string, error) { return fakeDiff, nil },
	})
	if err != nil {
		t.Fatalf("RunDiffCheck failed: %v", err)
	}
	if !res.OK || res.Status != "OK" {
		t.Fatalf("expected OK, got %+v", res)
	}
	if res.ProdLines != 2 || res.TestLines != 1 || res.ZeroBytes == 0 {
		t.Fatalf("unexpected bucket counts: %+v", res)
	}

	over, err := RunDiffCheck(DiffCheckOptions{
		Cwd:          ".",
		MaxProdLines: 1,
		GitDiff:      func(_, _ string) (string, error) { return fakeDiff, nil },
	})
	if err != nil {
		t.Fatalf("RunDiffCheck over-budget failed: %v", err)
	}
	if over.OK || over.Status != "SLICE_TOO_LARGE" || len(over.Breaches) == 0 {
		t.Fatalf("expected SLICE_TOO_LARGE, got %+v", over)
	}
}
