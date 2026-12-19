package runtime

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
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

func TestAppsLockMutexStaleReclaimAndTimeout(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	lockPath := AppsLockMutexPath(home)
	emptyLock := map[string]any{"schema": 1, "apps": map[string]any{}, "presets": map[string]any{}}

	// Legacy 1-byte Python lock file is reclaimed immediately and removed on release.
	if err := os.WriteFile(lockPath, []byte{0}, 0o600); err != nil {
		t.Fatalf("write 1-byte lock: %v", err)
	}
	if _, err := WriteAppsLock(home, emptyLock); err != nil {
		t.Fatalf("WriteAppsLock over legacy 1-byte lock failed: %v", err)
	}
	if _, err := os.Stat(lockPath); !os.IsNotExist(err) {
		t.Errorf("lockPath should be removed after WriteAppsLock, stat err=%v", err)
	}

	// Legacy 0-byte lock file older than 1s is reclaimed.
	if err := os.WriteFile(lockPath, nil, 0o600); err != nil {
		t.Fatalf("write 0-byte lock: %v", err)
	}
	oldTime := time.Now().Add(-2 * time.Second)
	if err := os.Chtimes(lockPath, oldTime, oldTime); err != nil {
		t.Fatalf("chtimes 0-byte lock: %v", err)
	}
	if _, err := WriteAppsLock(home, emptyLock); err != nil {
		t.Fatalf("WriteAppsLock over legacy 0-byte lock failed: %v", err)
	}

	// Corrupt non-JSON lock file older than 1s is reclaimed.
	if err := os.WriteFile(lockPath, []byte("not-json"), 0o600); err != nil {
		t.Fatalf("write non-JSON lock: %v", err)
	}
	if err := os.Chtimes(lockPath, oldTime, oldTime); err != nil {
		t.Fatalf("chtimes non-JSON lock: %v", err)
	}
	if _, err := WriteAppsLock(home, emptyLock); err != nil {
		t.Fatalf("WriteAppsLock over corrupt lock failed: %v", err)
	}

	// Expired-TTL JSON lock file is reclaimed even when PID is alive.
	expired, _ := json.Marshal(map[string]any{
		"pid":        os.Getpid(),
		"created_at": time.Now().Add(-10 * time.Minute).Unix(),
		"token":      "old-ttl",
	})
	if err := os.WriteFile(lockPath, expired, 0o600); err != nil {
		t.Fatalf("write expired lock: %v", err)
	}
	if _, err := WriteAppsLock(home, emptyLock); err != nil {
		t.Fatalf("WriteAppsLock over expired TTL lock failed: %v", err)
	}

	// Dead-PID JSON lock file is reclaimed immediately.
	dead, _ := json.Marshal(map[string]any{
		"pid":        9999999,
		"created_at": time.Now().Unix(),
		"token":      "dead-pid",
	})
	if err := os.WriteFile(lockPath, dead, 0o600); err != nil {
		t.Fatalf("write dead-pid lock: %v", err)
	}
	if _, err := WriteAppsLock(home, emptyLock); err != nil {
		t.Fatalf("WriteAppsLock over dead-pid lock failed: %v", err)
	}

	// Lock metadata written during critical section contains valid JSON {pid, created_at, token}.
	if _, err := UpdateAppsLock(home, func(d map[string]any) error {
		raw, rErr := os.ReadFile(lockPath)
		if rErr != nil {
			t.Fatalf("read held lockfile: %v", rErr)
		}
		var meta struct {
			PID       int    `json:"pid"`
			CreatedAt int64  `json:"created_at"`
			Token     string `json:"token"`
		}
		if err := json.Unmarshal(raw, &meta); err != nil || meta.PID != os.Getpid() || meta.CreatedAt <= 0 || meta.Token == "" {
			t.Fatalf("held lockfile metadata invalid: %q (err=%v)", string(raw), err)
		}
		return nil
	}); err != nil {
		t.Fatalf("UpdateAppsLock metadata check failed: %v", err)
	}

	// Active fresh lock owned by a live PID is not stolen and times out with TRUST_ERROR.
	live, _ := json.Marshal(map[string]any{
		"pid":        os.Getpid(),
		"created_at": time.Now().Unix(),
		"token":      "active-other",
	})
	if err := os.WriteFile(lockPath, live, 0o600); err != nil {
		t.Fatalf("write live lock: %v", err)
	}
	_, err := WriteAppsLock(home, emptyLock)
	assertTrustErr(t, err, "TRUST_ERROR")
	afterRaw, rErr := os.ReadFile(lockPath)
	if rErr != nil {
		t.Fatalf("active live lock was unexpectedly removed: %v", rErr)
	}
	if !strings.Contains(string(afterRaw), "active-other") {
		t.Errorf("active live lock was overwritten: %q", string(afterRaw))
	}
}

func TestDirectoryPresetTrustAndTamperMatrix(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	presetDir := filepath.Join(home, "presets", "official", "strict")
	if err := os.MkdirAll(presetDir, 0o700); err != nil {
		t.Fatalf("mkdir presetDir: %v", err)
	}
	presetJSONPath := filepath.Join(presetDir, "preset.json")
	agentsMDPath := filepath.Join(presetDir, "AGENTS.md")
	if err := os.WriteFile(presetJSONPath, []byte(`{"version":3,"roles":{}}`), 0o600); err != nil {
		t.Fatalf("write preset.json: %v", err)
	}
	if err := os.WriteFile(agentsMDPath, []byte("# Strict Guidance\n"), 0o600); err != nil {
		t.Fatalf("write AGENTS.md: %v", err)
	}
	presetSHA, err := SHA256File(presetJSONPath)
	if err != nil {
		t.Fatalf("sha preset.json: %v", err)
	}
	agentsSHA, err := SHA256File(agentsMDPath)
	if err != nil {
		t.Fatalf("sha AGENTS.md: %v", err)
	}

	lock, err := UpdateAppsLock(home, func(d map[string]any) error {
		d["presets"].(map[string]any)["official/strict"] = map[string]any{
			"version": "3",
			"source":  "official",
			"path":    "presets/official/strict/preset.json",
			"sha256":  presetSHA,
			"files": map[string]any{
				"preset.json": presetSHA,
				"AGENTS.md":   agentsSHA,
			},
		}
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateAppsLock directory preset: %v", err)
	}

	// Verify lockfile preserved the files map.
	reRead, err := ReadAppsLock(home)
	if err != nil {
		t.Fatalf("ReadAppsLock: %v", err)
	}
	lockedFiles, ok := reRead["presets"].(map[string]any)["official/strict"].(map[string]any)["files"].(map[string]any)
	if !ok || lockedFiles["preset.json"] != presetSHA || lockedFiles["AGENTS.md"] != agentsSHA {
		t.Fatalf("lockfile did not preserve preset files map: %#v", reRead["presets"])
	}

	// ResolvePresetPath, VerifyInstalledPreset, LoadVerifiedPreset succeed.
	key, resolvedPath, err := ResolvePresetPath(home, "official", "strict", nil)
	if err != nil || key != "official/strict" || resolvedPath != presetJSONPath {
		t.Fatalf("ResolvePresetPath dir = (%q, %q, %v)", key, resolvedPath, err)
	}
	gotPath, err := VerifyInstalledPreset(home, "official", "strict", lock, nil)
	if err != nil || gotPath != presetJSONPath {
		t.Fatalf("VerifyInstalledPreset dir = (%q, %v)", gotPath, err)
	}
	loaded, err := LoadVerifiedPreset(home, "official", "strict", lock, nil)
	if err != nil || loaded["version"] != float64(3) {
		t.Fatalf("LoadVerifiedPreset dir = (%#v, %v)", loaded, err)
	}

	// Regular OS metadata file in preset dir is ignored.
	dsStore := filepath.Join(presetDir, ".DS_Store")
	if err := os.WriteFile(dsStore, []byte("meta"), 0o600); err != nil {
		t.Fatalf("write .DS_Store: %v", err)
	}
	if _, err := VerifyInstalledPreset(home, "official", "strict", lock, nil); err != nil {
		t.Fatalf("VerifyInstalledPreset with .DS_Store failed: %v", err)
	}
	_ = os.Remove(dsStore)

	// Dirty-world 1: ambiguous co-existing flat .json and directory preset.json -> TAMPER_DETECTED.
	flatConflict := filepath.Join(home, "presets", "official", "strict.json")
	if err := os.WriteFile(flatConflict, []byte(`{"version":3}`), 0o600); err != nil {
		t.Fatalf("write flat conflict: %v", err)
	}
	_, _, ambErr := ResolvePresetPath(home, "official", "strict", nil)
	assertTrustErr(t, ambErr, "TAMPER_DETECTED")
	_, ambVerifyErr := VerifyInstalledPreset(home, "official", "strict", lock, nil)
	assertTrustErr(t, ambVerifyErr, "TAMPER_DETECTED")
	_ = os.Remove(flatConflict)

	// Dirty-world 2: extra rogue file in preset directory -> TAMPER_DETECTED.
	rogue := filepath.Join(presetDir, "rogue.md")
	if err := os.WriteFile(rogue, []byte("rogue\n"), 0o600); err != nil {
		t.Fatalf("write rogue: %v", err)
	}
	_, rogueErr := VerifyInstalledPreset(home, "official", "strict", lock, nil)
	assertTrustErr(t, rogueErr, "TAMPER_DETECTED")
	_ = os.Remove(rogue)

	// Dirty-world 3: 1-byte modification in AGENTS.md -> TAMPER_DETECTED.
	if err := os.WriteFile(agentsMDPath, []byte("# Strict GuidancE\n"), 0o600); err != nil {
		t.Fatalf("tamper AGENTS.md: %v", err)
	}
	_, tamperErr := VerifyInstalledPreset(home, "official", "strict", lock, nil)
	assertTrustErr(t, tamperErr, "TAMPER_DETECTED")
	if err := os.WriteFile(agentsMDPath, []byte("# Strict Guidance\n"), 0o600); err != nil {
		t.Fatalf("restore AGENTS.md: %v", err)
	}

	// Dirty-world 4: symlinked AGENTS.md -> TAMPER_DETECTED.
	targetOutside := filepath.Join(t.TempDir(), "outside.md")
	if err := os.WriteFile(targetOutside, []byte("# Strict Guidance\n"), 0o600); err != nil {
		t.Fatalf("write outside: %v", err)
	}
	_ = os.Remove(agentsMDPath)
	if err := os.Symlink(targetOutside, agentsMDPath); err == nil {
		_, symErr := VerifyInstalledPreset(home, "official", "strict", lock, nil)
		assertTrustErr(t, symErr, "TAMPER_DETECTED")
		_ = os.Remove(agentsMDPath)
	}

	// validateLock rejects invalid preset files maps.
	badLocks := []map[string]any{
		{
			"schema": 1, "apps": map[string]any{},
			"presets": map[string]any{
				"official/bad1": map[string]any{
					"path":   "presets/official/bad1/preset.json",
					"sha256": presetSHA,
					"files":  map[string]any{"preset.json": strings.Repeat("a", 64)},
				},
			},
		},
		{
			"schema": 1, "apps": map[string]any{},
			"presets": map[string]any{
				"official/bad2": map[string]any{
					"path":   "presets/official/bad2.json",
					"sha256": presetSHA,
					"files":  map[string]any{"preset.json": presetSHA},
				},
			},
		},
		{
			"schema": 1, "apps": map[string]any{},
			"presets": map[string]any{
				"official/bad3": map[string]any{
					"path":   "presets/official/bad3/preset.json",
					"sha256": presetSHA,
					"files":  map[string]any{"preset.json": presetSHA, "../escape.md": agentsSHA},
				},
			},
		},
		{
			"schema": 1, "apps": map[string]any{},
			"presets": map[string]any{
				"official/bad4": map[string]any{
					"path":   "presets/official/bad4/preset.json",
					"sha256": presetSHA,
					"files":  map[string]any{"preset.json": presetSHA, "AGENTS.md": "not-hex"},
				},
			},
		},
	}
	for i, bl := range badLocks {
		if _, err := validateLock(bl); err == nil {
			t.Errorf("validateLock badLocks[%d] succeeded, want TAMPER_DETECTED", i)
		} else {
			assertTrustErr(t, err, "TAMPER_DETECTED")
		}
	}
}
