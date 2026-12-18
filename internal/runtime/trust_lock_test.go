package runtime

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestAppsLockReadWriteUpdateAndConcurrentMutex(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	empty, err := ReadAppsLock(home)
	if err != nil {
		t.Fatalf("ReadAppsLock missing: %v", err)
	}
	if empty["schema"] != 1 || len(empty["apps"].(map[string]any)) != 0 || len(empty["presets"].(map[string]any)) != 0 {
		t.Fatalf("unexpected empty lock: %#v", empty)
	}

	written, err := WriteAppsLock(home, map[string]any{
		"schema":  1,
		"apps":    map[string]any{},
		"presets": map[string]any{},
	})
	if err != nil || written != AppsLockPath(home) {
		t.Fatalf("WriteAppsLock = (%q, %v)", written, err)
	}

	var wg sync.WaitGroup
	errs := make(chan error, 4)
	for _, nm := range []string{"app-a", "app-b", "app-c", "app-d"} {
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			_, uerr := UpdateAppsLock(home, func(d map[string]any) error {
				d["apps"].(map[string]any)[name] = map[string]any{
					"api_version": 1, "kind": "presets", "source": "official", "files": map[string]any{},
				}
				return nil
			})
			if uerr != nil {
				errs <- uerr
			}
		}(nm)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent UpdateAppsLock error: %v", err)
	}
	got, err := ReadAppsLock(home)
	if err != nil || len(got["apps"].(map[string]any)) != 4 {
		t.Fatalf("after concurrent updates = (%#v, %v)", got, err)
	}

	// Corrupt lockfile -> TAMPER_DETECTED with recovery hint.
	_ = ClearReadonly(AppsLockPath(home))
	if err := os.WriteFile(AppsLockPath(home), []byte("{bad json"), 0o600); err != nil {
		t.Fatalf("corrupt lock: %v", err)
	}
	_, badErr := ReadAppsLock(home)
	assertTrustErr(t, badErr, "TAMPER_DETECTED")
	if !strings.Contains(badErr.Error(), "delivery-gate setup") {
		t.Errorf("missing setup hint in lock error: %v", badErr)
	}
}

func TestVerifyInstalledAppInvariant3AndLoadVerifiedAppManifest(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	appDir := filepath.Join(home, "apps", "sample-app")
	if err := os.MkdirAll(appDir, 0o700); err != nil {
		t.Fatalf("mkdir appDir: %v", err)
	}
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	runPath := filepath.Join(appDir, "run.sh")
	if err := os.WriteFile(runPath, []byte("#!/bin/sh\necho ok\n"), 0o700); err != nil {
		t.Fatalf("write run.sh: %v", err)
	}
	agentsPath := filepath.Join(appDir, "AGENTS.md")
	if err := os.WriteFile(agentsPath, []byte("# Sample\n"), 0o600); err != nil {
		t.Fatalf("write AGENTS.md: %v", err)
	}
	runSHA, err := SHA256File(runPath)
	if err != nil {
		t.Fatalf("sha run.sh: %v", err)
	}
	agentsSHA, err := SHA256File(agentsPath)
	if err != nil {
		t.Fatalf("sha AGENTS.md: %v", err)
	}
	manifestPath := filepath.Join(appDir, "app.json")
	if err := os.WriteFile(manifestPath, []byte(`{"name":"sample-app","api_version":1,"files":{"AGENTS.md":"`+agentsSHA+`"}}`), 0o600); err != nil {
		t.Fatalf("write app.json: %v", err)
	}
	manifestSHA, err := SHA256File(manifestPath)
	if err != nil {
		t.Fatalf("sha app.json: %v", err)
	}

	lock, err := UpdateAppsLock(home, func(d map[string]any) error {
		apps := d["apps"].(map[string]any)
		apps["sample-app"] = map[string]any{
			"api_version": 1, "kind": "script", "source": "official", "entrypoint": "run.sh",
			"files": map[string]any{"run.sh": runSHA, "AGENTS.md": agentsSHA, "app.json": manifestSHA},
		}
		apps["presets-only"] = map[string]any{
			"api_version": 1, "kind": "presets", "source": "local", "files": map[string]any{},
		}
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateAppsLock: %v", err)
	}

	// Regular OS metadata files are ignored (Security Invariant #3).
	for _, meta := range []string{".DS_Store", "Thumbs.db", "desktop.ini"} {
		if err := os.WriteFile(filepath.Join(appDir, meta), []byte("meta"), 0o600); err != nil {
			t.Fatalf("write %s: %v", meta, err)
		}
	}
	if _, err := VerifyInstalledApp(home, "sample-app", lock); err != nil {
		t.Fatalf("VerifyInstalledApp with regular OS metadata failed: %v", err)
	}
	mf, err := LoadVerifiedAppManifest(home, "sample-app", lock)
	if err != nil || mf["name"] != "sample-app" {
		t.Fatalf("LoadVerifiedAppManifest = (%#v, %v)", mf, err)
	}
	if _, err := VerifyInstalledApp(home, "presets-only", lock); err != nil {
		t.Fatalf("presets-only app without directory failed: %v", err)
	}

	// Symlinked .DS_Store MUST fail with TAMPER_DETECTED (Security Invariant #3).
	_ = os.Remove(filepath.Join(appDir, ".DS_Store"))
	if err := os.Symlink(runPath, filepath.Join(appDir, ".DS_Store")); err == nil {
		_, symErr := VerifyInstalledApp(home, "sample-app", lock)
		assertTrustErr(t, symErr, "TAMPER_DETECTED")
		_ = os.Remove(filepath.Join(appDir, ".DS_Store"))
	}

	// __pycache__ and .pyc files MUST NOT be ignored (Security Invariant #3).
	pycDir := filepath.Join(appDir, "__pycache__")
	if err := os.MkdirAll(pycDir, 0o700); err != nil {
		t.Fatalf("mkdir __pycache__: %v", err)
	}
	if err := os.WriteFile(filepath.Join(pycDir, "mod.cpython-312.pyc"), []byte("pyc"), 0o600); err != nil {
		t.Fatalf("write pyc: %v", err)
	}
	_, pycErr := VerifyInstalledApp(home, "sample-app", lock)
	assertTrustErr(t, pycErr, "TAMPER_DETECTED")
	if !strings.Contains(pycErr.Error(), "delivery-gate app update sample-app") {
		t.Errorf("missing recovery hint in pyc error: %v", pycErr)
	}
	_ = os.RemoveAll(pycDir)

	// Standalone .pyc file MUST also fail with TAMPER_DETECTED.
	badPyc := filepath.Join(appDir, "helper.pyc")
	if err := os.WriteFile(badPyc, []byte("pyc"), 0o600); err != nil {
		t.Fatalf("write helper.pyc: %v", err)
	}
	_, badPycErr := VerifyInstalledApp(home, "sample-app", lock)
	assertTrustErr(t, badPycErr, "TAMPER_DETECTED")
	_ = os.Remove(badPyc)

	// Tampered file content -> TAMPER_DETECTED.
	if err := os.WriteFile(runPath, []byte("#!/bin/sh\necho tampered\n"), 0o700); err != nil {
		t.Fatalf("tamper run.sh: %v", err)
	}
	_, tampErr := VerifyInstalledApp(home, "sample-app", lock)
	assertTrustErr(t, tampErr, "TAMPER_DETECTED")

	// Unlocked app -> BLOCKED_INFRA.
	_, unlockedErr := VerifyInstalledApp(home, "missing-app", lock)
	assertTrustErr(t, unlockedErr, "BLOCKED_INFRA")
}

func TestResolvePresetPathVerifyAndLoadVerifiedPreset(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	officialPath := filepath.Join(home, "presets", "official", "base.json")
	if err := os.MkdirAll(filepath.Dir(officialPath), 0o700); err != nil {
		t.Fatalf("mkdir presets: %v", err)
	}
	if err := os.WriteFile(officialPath, []byte(`{"version":3,"roles":{}}`), 0o600); err != nil {
		t.Fatalf("write preset: %v", err)
	}
	sha, err := SHA256File(officialPath)
	if err != nil {
		t.Fatalf("sha preset: %v", err)
	}

	appPresetPath := filepath.Join(home, "apps", "bundle-app", "presets", "team.json")
	if err := os.MkdirAll(filepath.Dir(appPresetPath), 0o700); err != nil {
		t.Fatalf("mkdir app presets: %v", err)
	}
	if err := os.WriteFile(appPresetPath, []byte(`{"version":3}`), 0o600); err != nil {
		t.Fatalf("write app preset: %v", err)
	}

	k, p, err := ResolvePresetPath(home, "bundle-app", "team", []map[string]any{})
	if err != nil || k != "bundle-app/team" || p != appPresetPath {
		t.Fatalf("ResolvePresetPath app bundle = (%q, %q, %v)", k, p, err)
	}

	lock, err := UpdateAppsLock(home, func(d map[string]any) error {
		d["presets"].(map[string]any)["official/base"] = map[string]any{
			"source": "official", "path": "presets/official/base.json", "sha256": sha,
		}
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateAppsLock: %v", err)
	}

	gotPath, err := VerifyInstalledPreset(home, "official", "base", lock, nil)
	if err != nil || gotPath != officialPath {
		t.Fatalf("VerifyInstalledPreset = (%q, %v)", gotPath, err)
	}
	loaded, err := LoadVerifiedPreset(home, "official", "base", lock, nil)
	if err != nil || loaded["version"] != float64(3) {
		t.Fatalf("LoadVerifiedPreset = (%#v, %v)", loaded, err)
	}

	// Unlocked preset -> BLOCKED_INFRA.
	_, uErr := VerifyInstalledPreset(home, "official", "missing", lock, nil)
	assertTrustErr(t, uErr, "BLOCKED_INFRA")

	// Tampered preset -> TAMPER_DETECTED with recovery hint.
	if err := os.WriteFile(officialPath, []byte(`{"version":3,"tampered":true}`), 0o600); err != nil {
		t.Fatalf("tamper preset: %v", err)
	}
	_, pErr := VerifyInstalledPreset(home, "official", "base", lock, nil)
	assertTrustErr(t, pErr, "TAMPER_DETECTED")
	if !strings.Contains(pErr.Error(), "delivery-gate preset update official/base") {
		t.Errorf("missing preset recovery hint: %v", pErr)
	}
}
