package runtime

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func assertMktErr(t *testing.T, err error, wantCode string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected MarketplaceError(%s), got nil", wantCode)
	}
	var me *MarketplaceError
	if !errors.As(err, &me) {
		t.Fatalf("expected *MarketplaceError, got %T: %v", err, err)
	}
	if wantCode != "" && me.Code != wantCode {
		t.Errorf("MarketplaceError.Code = %q, want %q (msg=%q)", me.Code, wantCode, me.Message)
	}
}

func shaHex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

func TestCurrentPlatformAndOfflineAndGitFetch(t *testing.T) {
	cases := [][3]string{
		{"linux", "x86_64", "linux-amd64"},
		{"linux", "aarch64", "linux-arm64"},
		{"darwin", "arm64", "darwin-arm64"},
		{"windows", "amd64", "windows-amd64"},
		{"win32", "arm64", "windows-arm64"},
	}
	for _, tc := range cases {
		if got := CurrentPlatform(tc[0], tc[1]); got != tc[2] {
			t.Errorf("CurrentPlatform(%q, %q) = %q, want %q", tc[0], tc[1], got, tc[2])
		}
	}
	if got := CurrentPlatform("", ""); !strings.Contains(got, "-") {
		t.Errorf("default CurrentPlatform = %q, want os-arch", got)
	}

	_, err := FetchSourceBytes(map[string]any{"url": "https://example.test/index.json"}, "index.json", MarketplaceNet{Offline: true})
	assertMktErr(t, err, "BLOCKED_INFRA")

	t.Setenv("DELIVERY_GATE_OFFLINE", "1")
	_, err = FetchSourceBytes(map[string]any{"url": "https://example.test/index.json"}, "index.json", MarketplaceNet{})
	assertMktErr(t, err, "BLOCKED_INFRA")
	t.Setenv("DELIVERY_GATE_OFFLINE", "0")

	// Git archive runner path verifies GIT_TERMINAL_PROMPT=0.
	var sawPromptZero bool
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	payload := []byte(`{"schema":1,"apps":{}}`)
	_ = tw.WriteHeader(&tar.Header{Name: "index.json", Mode: 0o644, Size: int64(len(payload)), Typeflag: tar.TypeReg})
	_, _ = tw.Write(payload)
	_ = tw.Close()

	got, err := FetchSourceBytes(
		map[string]any{"url": "https://github.com/acme/team-apps", "repo": "acme/team-apps", "ref": "main"},
		"index.json",
		MarketplaceNet{
			Runner: func(argv []string, env []string, _ time.Duration) (CommandResult, error) {
				if slices.Contains(env, "GIT_TERMINAL_PROMPT=0") {
					sawPromptZero = true
				}
				return CommandResult{ExitCode: 0, Stdout: string(tarBuf.Bytes())}, nil
			},
		},
	)
	if err != nil || string(got) != string(payload) {
		t.Fatalf("FetchSourceBytes git archive = (%q, %v)", string(got), err)
	}
	if !sawPromptZero {
		t.Errorf("expected GIT_TERMINAL_PROMPT=0 in git runner env")
	}
}

func TestInstallAppScriptAndArtifactAndErrors(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	// Build script app fixtures.
	scriptBody := []byte("#!/bin/sh\necho hi\n")
	scriptManifest, _ := json.Marshal(map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        "demo-script",
		"version":     "1.0.0",
		"entrypoint":  "run.sh",
		"files":       map[string]any{"run.sh": shaHex(scriptBody)},
	})

	// Build artifact zip fixture for current platform.
	plat := CurrentPlatform("", "")
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	w, _ := zw.Create("bin/demo")
	_, _ = w.Write([]byte("binary"))
	_ = zw.Close()
	zipBytes := zipBuf.Bytes()
	artManifest, _ := json.Marshal(map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        "demo-art",
		"version":     "2.0.0",
		"artifacts": map[string]any{
			plat: map[string]any{
				"url":        "https://cdn.example.test/demo.zip",
				"sha256":     shaHex(zipBytes),
				"entrypoint": "bin/demo",
			},
		},
	})

	indexBytes, _ := json.Marshal(map[string]any{
		"schema": 1,
		"apps": map[string]any{
			"demo-script": map[string]any{
				"version":         "1.0.0",
				"manifest_url":    "https://cdn.example.test/apps/demo-script/app.json",
				"manifest_sha256": shaHex(scriptManifest),
			},
			"demo-art": map[string]any{
				"version":         "2.0.0",
				"manifest_url":    "https://cdn.example.test/apps/demo-art/app.json",
				"manifest_sha256": shaHex(artManifest),
			},
			"bad-sha": map[string]any{
				"version":         "1.0.0",
				"manifest_url":    "https://cdn.example.test/apps/demo-script/app.json",
				"manifest_sha256": strings.Repeat("0", 64),
			},
		},
	})

	urls := map[string][]byte{
		"https://cdn.example.test/index.json":                indexBytes,
		"https://cdn.example.test/apps/demo-script/app.json": scriptManifest,
		"https://cdn.example.test/apps/demo-script/run.sh":   scriptBody,
		"https://cdn.example.test/apps/demo-art/app.json":    artManifest,
		"https://cdn.example.test/demo.zip":                  zipBytes,
	}
	netCfg := MarketplaceNet{
		OfficialIndexURL: "https://cdn.example.test/index.json",
		HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
			if b, ok := urls[rawURL]; ok {
				return b, nil
			}
			return nil, errors.New("404: " + rawURL)
		},
	}

	ent1, err := InstallApp(home, "demo-script", InstallAppOptions{Net: netCfg})
	if err != nil || ent1["kind"] != "script" || ent1["name"] != "demo-script" {
		t.Fatalf("InstallApp script = (%#v, %v)", ent1, err)
	}
	if _, err := VerifyInstalledApp(home, "demo-script", nil); err != nil {
		t.Fatalf("VerifyInstalledApp demo-script failed: %v", err)
	}

	ent2, err := InstallApp(home, "demo-art", InstallAppOptions{Net: netCfg})
	if err != nil || ent2["kind"] != "artifact" || ent2["entrypoint"] != "bin/demo" {
		t.Fatalf("InstallApp artifact = (%#v, %v)", ent2, err)
	}
	if _, err := VerifyInstalledApp(home, "demo-art", nil); err != nil {
		t.Fatalf("VerifyInstalledApp demo-art failed: %v", err)
	}

	_, badErr := InstallApp(home, "bad-sha", InstallAppOptions{Net: netCfg})
	assertMktErr(t, badErr, "TAMPER_DETECTED")

	_, missErr := InstallApp(home, "unknown-app", InstallAppOptions{Net: netCfg})
	assertMktErr(t, missErr, "UNTRUSTED_APP")

	// Malformed git source URL must return BLOCKED_INFRA without panicking.
	_, badURLErr := FetchSourceBytes(map[string]any{"url": "://bad", "repo": "acme/team-apps"}, "index.json", MarketplaceNet{})
	assertMktErr(t, badURLErr, "BLOCKED_INFRA")

	// Direct HTTPS repo URL install must store string repo and fetch via git runner, not HTTP parent index.json.
	gitScript := []byte("#!/bin/sh\necho git\n")
	gitMF, _ := json.Marshal(map[string]any{
		"schema": 1, "api_version": 1, "name": "team-apps", "version": "1.0.0",
		"entrypoint": "run.sh", "files": map[string]any{"run.sh": shaHex(gitScript)},
	})
	gitIdx, _ := json.Marshal(map[string]any{
		"schema": 1, "apps": map[string]any{
			"team-apps": map[string]any{"version": "1.0.0", "manifest_url": "apps/team-apps/app.json", "manifest_sha256": shaHex(gitMF)},
		},
	})
	gitFiles := map[string][]byte{
		"index.json":              gitIdx,
		"apps/team-apps/app.json": gitMF,
		"apps/team-apps/run.sh":   gitScript,
	}
	gitEnt, err := InstallApp(home, "https://github.com/acme/team-apps", InstallAppOptions{
		Net: MarketplaceNet{
			HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
				return nil, errors.New("unexpected HTTP fetch: " + rawURL)
			},
			Runner: func(argv []string, _ []string, _ time.Duration) (CommandResult, error) {
				rel := argv[len(argv)-1]
				b, ok := gitFiles[rel]
				if !ok {
					return CommandResult{ExitCode: 1}, nil
				}
				var tb bytes.Buffer
				tw := tar.NewWriter(&tb)
				_ = tw.WriteHeader(&tar.Header{Name: rel, Mode: 0o644, Size: int64(len(b)), Typeflag: tar.TypeReg})
				_, _ = tw.Write(b)
				_ = tw.Close()
				return CommandResult{ExitCode: 0, Stdout: string(tb.Bytes())}, nil
			},
		},
	})
	if err != nil || gitEnt["name"] != "team-apps" {
		t.Fatalf("InstallApp direct HTTPS repo URL = (%#v, %v)", gitEnt, err)
	}

	// Relative artifact URL containing invalid percent-escape ("dist/100%.zip") must not panic.
	pctMF, _ := json.Marshal(map[string]any{
		"schema": 1, "api_version": 1, "name": "pct-art", "version": "1.0.0",
		"artifacts": map[string]any{
			plat: map[string]any{"url": "dist/100%.zip", "sha256": shaHex(zipBytes), "entrypoint": "bin/demo"},
		},
	})
	pctIdx, _ := json.Marshal(map[string]any{
		"schema": 1, "apps": map[string]any{
			"pct-art": map[string]any{"version": "1.0.0", "manifest_url": "apps/pct-art/app.json", "manifest_sha256": shaHex(pctMF)},
		},
	})
	pctFiles := map[string][]byte{
		"index.json":            pctIdx,
		"apps/pct-art/app.json": pctMF,
		"dist/100%.zip":         zipBytes,
	}
	pctEnt, err := InstallApp(home, "https://github.com/acme/pct-art", InstallAppOptions{
		Net: MarketplaceNet{
			Runner: func(argv []string, _ []string, _ time.Duration) (CommandResult, error) {
				rel := argv[len(argv)-1]
				b, ok := pctFiles[rel]
				if !ok {
					return CommandResult{ExitCode: 1}, nil
				}
				var tb bytes.Buffer
				tw := tar.NewWriter(&tb)
				_ = tw.WriteHeader(&tar.Header{Name: rel, Mode: 0o644, Size: int64(len(b)), Typeflag: tar.TypeReg})
				_, _ = tw.Write(b)
				_ = tw.Close()
				return CommandResult{ExitCode: 0, Stdout: string(tb.Bytes())}, nil
			},
		},
	})
	if err != nil || pctEnt["name"] != "pct-art" {
		t.Fatalf("InstallApp dist/100%%.zip = (%#v, %v)", pctEnt, err)
	}
}

func TestSwapInstalledDirPreservesExistingOnStagingFailure(t *testing.T) {
	tmp := t.TempDir()
	appsRoot := filepath.Join(tmp, "apps")
	dst := filepath.Join(appsRoot, "demo")
	if err := os.MkdirAll(filepath.Join(dst, "bin"), 0o700); err != nil {
		t.Fatalf("mkdir dst: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dst, "app.json"), []byte(`{"name":"demo","version":"1.0.0"}`), 0o600); err != nil {
		t.Fatalf("write app.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dst, "bin", "tool"), []byte("v1-binary"), 0o700); err != nil {
		t.Fatalf("write tool: %v", err)
	}
	applyReadonlyTree(dst)
	t.Cleanup(func() { _ = ClearReadonlyTree(appsRoot) })

	if err := swapInstalledDir(filepath.Join(tmp, "nonexistent-stage"), dst); err == nil {
		t.Fatalf("swapInstalledDir(missing stage) = nil, want error")
	}

	gotBin, err := os.ReadFile(filepath.Join(dst, "bin", "tool"))
	if err != nil {
		t.Fatalf("existing installed binary lost after failed swap: %v", err)
	}
	if string(gotBin) != "v1-binary" {
		t.Errorf("existing installed binary = %q, want %q", string(gotBin), "v1-binary")
	}
	entries, err := os.ReadDir(appsRoot)
	if err != nil {
		t.Fatalf("readdir appsRoot: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "demo" {
		t.Errorf("unexpected leftover entries in appsRoot after rollback: %v", entries)
	}
}

func TestSwapInstalledDirReplacesCleanlyWithoutLeftoverBackup(t *testing.T) {
	tmp := t.TempDir()
	appsRoot := filepath.Join(tmp, "apps")
	dst := filepath.Join(appsRoot, "demo")
	stg := filepath.Join(tmp, "stage-demo")
	if err := os.MkdirAll(dst, 0o700); err != nil {
		t.Fatalf("mkdir dst: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dst, "version.txt"), []byte("v1"), 0o600); err != nil {
		t.Fatalf("write v1: %v", err)
	}
	applyReadonlyTree(dst)
	t.Cleanup(func() { _ = ClearReadonlyTree(appsRoot) })

	if err := os.MkdirAll(stg, 0o700); err != nil {
		t.Fatalf("mkdir stg: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stg, "version.txt"), []byte("v2"), 0o600); err != nil {
		t.Fatalf("write v2: %v", err)
	}

	if err := swapInstalledDir(stg, dst); err != nil {
		t.Fatalf("swapInstalledDir: %v", err)
	}
	got, err := os.ReadFile(filepath.Join(dst, "version.txt"))
	if err != nil || string(got) != "v2" {
		t.Fatalf("swapped version.txt = (%q, %v), want v2", string(got), err)
	}
	entries, err := os.ReadDir(appsRoot)
	if err != nil {
		t.Fatalf("readdir appsRoot: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "demo" {
		t.Errorf("unexpected leftover backup entries in appsRoot: %v", entries)
	}
}

func TestSwapInstalledDirFallsBackToInPlaceMoveOnDirLock(t *testing.T) {
	tmp := t.TempDir()
	appsRoot := filepath.Join(tmp, "apps")
	dst := filepath.Join(appsRoot, "demo")
	stg := filepath.Join(tmp, "stage-demo")
	if err := os.MkdirAll(filepath.Join(dst, "bin"), 0o700); err != nil {
		t.Fatalf("mkdir dst: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dst, "app.json"), []byte(`{"name":"demo","version":"1.0.0"}`), 0o600); err != nil {
		t.Fatalf("write old app.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dst, "bin", "tool"), []byte("v1-binary"), 0o700); err != nil {
		t.Fatalf("write old tool: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dst, "old-only.txt"), []byte("stale"), 0o600); err != nil {
		t.Fatalf("write old-only.txt: %v", err)
	}
	applyReadonlyTree(dst)
	t.Cleanup(func() { _ = ClearReadonlyTree(appsRoot) })

	if err := os.MkdirAll(filepath.Join(stg, "bin"), 0o700); err != nil {
		t.Fatalf("mkdir stg: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stg, "app.json"), []byte(`{"name":"demo","version":"2.0.0"}`), 0o600); err != nil {
		t.Fatalf("write new app.json: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stg, "bin", "tool"), []byte("v2-binary"), 0o700); err != nil {
		t.Fatalf("write new tool: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stg, "extra.txt"), []byte("new"), 0o600); err != nil {
		t.Fatalf("write extra.txt: %v", err)
	}

	var dirRenameFailed bool
	renameFn := func(oldpath, newpath string) error {
		if oldpath == dst && strings.HasPrefix(filepath.Base(newpath), "demo.old.") {
			dirRenameFailed = true
			return os.ErrPermission
		}
		return os.Rename(oldpath, newpath)
	}

	if err := swapInstalledDirWithRename(stg, dst, renameFn); err != nil {
		t.Fatalf("swapInstalledDirWithRename: %v", err)
	}
	if !dirRenameFailed {
		t.Fatal("expected directory rename attempt to be intercepted")
	}

	gotTool, err := os.ReadFile(filepath.Join(dst, "bin", "tool"))
	if err != nil || string(gotTool) != "v2-binary" {
		t.Fatalf("dst bin/tool = (%q, %v), want v2-binary", string(gotTool), err)
	}
	gotExtra, err := os.ReadFile(filepath.Join(dst, "extra.txt"))
	if err != nil || string(gotExtra) != "new" {
		t.Fatalf("dst extra.txt = (%q, %v), want new", string(gotExtra), err)
	}
	if _, err := os.Stat(filepath.Join(dst, "old-only.txt")); !os.IsNotExist(err) {
		t.Errorf("expected old-only.txt to be removed from dst, stat err = %v", err)
	}
	_ = filepath.WalkDir(dst, func(p string, d os.DirEntry, werr error) error {
		if werr != nil || p == dst {
			return werr
		}
		if strings.Contains(d.Name(), ".old") {
			t.Errorf("unexpected .old entry inside dst: %s", p)
		}
		return nil
	})
}

func TestSwapInstalledDirInPlaceRollsBackOnFileMoveFailure(t *testing.T) {
	tmp := t.TempDir()
	appsRoot := filepath.Join(tmp, "apps")
	dst := filepath.Join(appsRoot, "demo")
	stg := filepath.Join(tmp, "stage-demo")
	if err := os.MkdirAll(dst, 0o700); err != nil {
		t.Fatalf("mkdir dst: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dst, "a.txt"), []byte("v1-a"), 0o600); err != nil {
		t.Fatalf("write old a.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dst, "b.txt"), []byte("v1-b"), 0o600); err != nil {
		t.Fatalf("write old b.txt: %v", err)
	}
	applyReadonlyTree(dst)
	t.Cleanup(func() { _ = ClearReadonlyTree(appsRoot) })

	if err := os.MkdirAll(stg, 0o700); err != nil {
		t.Fatalf("mkdir stg: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stg, "a.txt"), []byte("v2-a"), 0o600); err != nil {
		t.Fatalf("write new a.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(stg, "b.txt"), []byte("v2-b"), 0o600); err != nil {
		t.Fatalf("write new b.txt: %v", err)
	}

	movedOut := 0
	renameFn := func(oldpath, newpath string) error {
		if oldpath == dst && strings.HasPrefix(filepath.Base(newpath), "demo.old.") {
			return os.ErrPermission
		}
		if filepath.Dir(oldpath) == dst && strings.Contains(newpath, ".old.") {
			movedOut++
			if movedOut >= 2 {
				return errors.New("simulated file move failure")
			}
		}
		return os.Rename(oldpath, newpath)
	}

	if err := swapInstalledDirWithRename(stg, dst, renameFn); err == nil {
		t.Fatal("swapInstalledDirWithRename = nil, want error on file move failure")
	}

	gotA, err := os.ReadFile(filepath.Join(dst, "a.txt"))
	if err != nil || string(gotA) != "v1-a" {
		t.Errorf("dst a.txt after rollback = (%q, %v), want v1-a", string(gotA), err)
	}
	gotB, err := os.ReadFile(filepath.Join(dst, "b.txt"))
	if err != nil || string(gotB) != "v1-b" {
		t.Errorf("dst b.txt after rollback = (%q, %v), want v1-b", string(gotB), err)
	}
}
