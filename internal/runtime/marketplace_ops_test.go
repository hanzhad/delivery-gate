package runtime

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRegisterLocalAppListAndRemoveOps(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "dg-home")
	srcDir := filepath.Join(tmp, "my-local-app")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	if err := os.MkdirAll(filepath.Join(srcDir, "__pycache__"), 0o700); err != nil {
		t.Fatalf("mkdir src: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "run.sh"), []byte("#!/bin/sh\necho local\n"), 0o700); err != nil {
		t.Fatalf("write run.sh: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "__pycache__", "ignored.pyc"), []byte("pyc"), 0o600); err != nil {
		t.Fatalf("write pyc: %v", err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "app.json"), []byte(`{"schema":1,"api_version":1,"name":"my-hook","entrypoint":"run.sh"}`), 0o600); err != nil {
		t.Fatalf("write app.json: %v", err)
	}

	_, noConfirm := RegisterLocalApp(home, srcDir, RegisterLocalAppOptions{})
	assertMktErr(t, noConfirm, "NEEDS_OWNER")

	_, overlapErr := RegisterLocalApp(home, filepath.Join(home, "sub"), RegisterLocalAppOptions{ConfirmOwner: true})
	assertMktErr(t, overlapErr, "NOT_FOUND")
	if err := os.MkdirAll(filepath.Join(home, "sub"), 0o700); err != nil {
		t.Fatalf("mkdir overlap: %v", err)
	}
	_, overlapErr2 := RegisterLocalApp(home, filepath.Join(home, "sub"), RegisterLocalAppOptions{ConfirmOwner: true})
	assertMktErr(t, overlapErr2, "CONFIG_ERROR")

	ent, err := RegisterLocalApp(home, srcDir, RegisterLocalAppOptions{ConfirmOwner: true})
	if err != nil || ent["source"] != "local" || ent["name"] != "my-hook" {
		t.Fatalf("RegisterLocalApp = (%#v, %v)", ent, err)
	}
	if _, err := VerifyInstalledApp(home, "my-hook", nil); err != nil {
		t.Fatalf("VerifyInstalledApp my-hook failed: %v", err)
	}

	listed, err := ListApps(home)
	if err != nil || len(listed) != 1 || listed[0].Name != "my-hook" || listed[0].Source != "local" {
		t.Fatalf("ListApps = (%#v, %v)", listed, err)
	}

	// Non-local collision requires Force.
	_, err = UpdateAppsLock(home, func(d map[string]any) error {
		d["apps"].(map[string]any)["my-hook"].(map[string]any)["source"] = "official"
		return nil
	})
	if err != nil {
		t.Fatalf("update source to official: %v", err)
	}
	_, existsErr := RegisterLocalApp(home, srcDir, RegisterLocalAppOptions{ConfirmOwner: true})
	assertMktErr(t, existsErr, "EXISTS")
	if _, err := RegisterLocalApp(home, srcDir, RegisterLocalAppOptions{ConfirmOwner: true, Force: true}); err != nil {
		t.Fatalf("RegisterLocalApp with Force failed: %v", err)
	}

	// RemoveApp requires confirmOwner for local apps.
	_, rmNoConfirm := RemoveApp(home, "my-hook", false)
	assertMktErr(t, rmNoConfirm, "NEEDS_OWNER")
	removed, err := RemoveApp(home, "my-hook", true)
	if err != nil || removed != "my-hook" {
		t.Fatalf("RemoveApp = (%q, %v)", removed, err)
	}
	listedAfter, err := ListApps(home)
	if err != nil || len(listedAfter) != 0 {
		t.Fatalf("ListApps after remove = (%#v, %v)", listedAfter, err)
	}

	// Forbidden config dir inside local source dir -> TAMPER_DETECTED.
	if err := os.MkdirAll(filepath.Join(srcDir, "."+"delivery-gate"), 0o700); err != nil {
		t.Fatalf("mkdir forbidden: %v", err)
	}
	_, dgErr := RegisterLocalApp(home, srcDir, RegisterLocalAppOptions{ConfirmOwner: true})
	assertMktErr(t, dgErr, "TAMPER_DETECTED")
}

func TestUpdateAppsSkipsLocalAndUnchangedAndReinstallsChanged(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "dg-home")
	localSrc := filepath.Join(tmp, "local-src")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	if err := os.MkdirAll(localSrc, 0o700); err != nil {
		t.Fatalf("mkdir localSrc: %v", err)
	}
	if err := os.WriteFile(filepath.Join(localSrc, "run.sh"), []byte("#!/bin/sh\necho l\n"), 0o700); err != nil {
		t.Fatalf("write local run.sh: %v", err)
	}
	if err := os.WriteFile(filepath.Join(localSrc, "app.json"), []byte(`{"schema":1,"api_version":1,"name":"loc-app","entrypoint":"run.sh"}`), 0o600); err != nil {
		t.Fatalf("write local app.json: %v", err)
	}
	if _, err := RegisterLocalApp(home, localSrc, RegisterLocalAppOptions{ConfirmOwner: true}); err != nil {
		t.Fatalf("register loc-app: %v", err)
	}

	scriptV1 := []byte("#!/bin/sh\necho v1\n")
	mfV1, _ := json.Marshal(map[string]any{
		"schema": 1, "api_version": 1, "name": "off-app", "version": "1.0.0",
		"entrypoint": "run.sh", "files": map[string]any{"run.sh": shaHex(scriptV1)},
	})
	idxV1, _ := json.Marshal(map[string]any{
		"schema": 1,
		"apps": map[string]any{
			"off-app": map[string]any{
				"version":         "1.0.0",
				"manifest_url":    "https://cdn.example.test/apps/off-app/app.json",
				"manifest_sha256": shaHex(mfV1),
			},
		},
	})

	urls := map[string][]byte{
		"https://cdn.example.test/index.json":              idxV1,
		"https://cdn.example.test/apps/off-app/app.json":   mfV1,
		"https://cdn.example.test/apps/off-app/run.sh":     scriptV1,
	}
	fetches := map[string]int{}
	netCfg := MarketplaceNet{
		OfficialIndexURL: "https://cdn.example.test/index.json",
		HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
			fetches[rawURL]++
			if b, ok := urls[rawURL]; ok {
				return b, nil
			}
			return nil, errors.New("404: " + rawURL)
		},
	}

	if _, err := InstallApp(home, "off-app", InstallAppOptions{Net: netCfg}); err != nil {
		t.Fatalf("InstallApp off-app v1: %v", err)
	}

	// Explicit update of local app -> CONFIG_ERROR.
	_, locErr := UpdateApps(home, UpdateAppsOptions{Name: "loc-app", Net: netCfg})
	assertMktErr(t, locErr, "CONFIG_ERROR")

	// Update all when unchanged: skips loc-app and skips downloading off-app!
	fetches = map[string]int{}
	res1, err := UpdateApps(home, UpdateAppsOptions{Net: netCfg})
	if err != nil {
		t.Fatalf("UpdateApps unchanged: %v", err)
	}
	if len(res1.Updated) != 0 || len(res1.Unchanged) != 1 || res1.Unchanged[0] != "off-app" || len(res1.SkippedLocal) != 1 || res1.SkippedLocal[0] != "loc-app" {
		t.Fatalf("unexpected UpdateApps unchanged result: %#v", res1)
	}
	if fetches["https://cdn.example.test/apps/off-app/app.json"] != 0 || fetches["https://cdn.example.test/apps/off-app/run.sh"] != 0 {
		t.Errorf("expected zero manifest/script fetches when unchanged, got %#v", fetches)
	}

	// Bump catalog to v2 -> reinstalls off-app.
	scriptV2 := []byte("#!/bin/sh\necho v2\n")
	mfV2, _ := json.Marshal(map[string]any{
		"schema": 1, "api_version": 1, "name": "off-app", "version": "2.0.0",
		"entrypoint": "run.sh", "files": map[string]any{"run.sh": shaHex(scriptV2)},
	})
	idxV2, _ := json.Marshal(map[string]any{
		"schema": 1,
		"apps": map[string]any{
			"off-app": map[string]any{
				"version":         "2.0.0",
				"manifest_url":    "https://cdn.example.test/apps/off-app/app.json",
				"manifest_sha256": shaHex(mfV2),
			},
		},
	})
	urls["https://cdn.example.test/index.json"] = idxV2
	urls["https://cdn.example.test/apps/off-app/app.json"] = mfV2
	urls["https://cdn.example.test/apps/off-app/run.sh"] = scriptV2

	res2, err := UpdateApps(home, UpdateAppsOptions{Net: netCfg})
	if err != nil {
		t.Fatalf("UpdateApps v2: %v", err)
	}
	if len(res2.Updated) != 1 || res2.Updated[0]["version"] != "2.0.0" {
		t.Fatalf("unexpected UpdateApps v2 result: %#v", res2)
	}
}

func TestSourceAddListAndRemoveOps(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	spec, err := AddSource(home, "https://github.com/acme/team-apps.git", "team", "main")
	if err != nil || spec.Name != "team" {
		t.Fatalf("AddSource = (%#v, %v)", spec, err)
	}
	srcs, err := ListSources(home)
	if err != nil || len(srcs) != 1 || srcs[0]["name"] != "team" {
		t.Fatalf("ListSources = (%#v, %v)", srcs, err)
	}
	removed, err := RemoveSource(home, "team")
	if err != nil || removed != "team" {
		t.Fatalf("RemoveSource = (%q, %v)", removed, err)
	}
	_, missErr := RemoveSource(home, "team")
	assertMktErr(t, missErr, "NOT_FOUND")
}

func TestUpdateAppsPrunesStaleBackupOnUnchangedApp(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	scriptV1 := []byte("#!/bin/sh\necho v1\n")
	mfV1, _ := json.Marshal(map[string]any{
		"schema": 1, "api_version": 1, "name": "off-app", "version": "1.0.0",
		"entrypoint": "run.sh", "files": map[string]any{"run.sh": shaHex(scriptV1)},
	})
	idxV1, _ := json.Marshal(map[string]any{
		"schema": 1,
		"apps": map[string]any{
			"off-app": map[string]any{
				"version":         "1.0.0",
				"manifest_url":    "https://cdn.example.test/apps/off-app/app.json",
				"manifest_sha256": shaHex(mfV1),
			},
		},
	})

	urls := map[string][]byte{
		"https://cdn.example.test/index.json":            idxV1,
		"https://cdn.example.test/apps/off-app/app.json": mfV1,
		"https://cdn.example.test/apps/off-app/run.sh":   scriptV1,
	}
	fetches := map[string]int{}
	netCfg := MarketplaceNet{
		OfficialIndexURL: "https://cdn.example.test/index.json",
		HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
			fetches[rawURL]++
			if b, ok := urls[rawURL]; ok {
				return b, nil
			}
			return nil, errors.New("404: " + rawURL)
		},
	}

	if _, err := InstallApp(home, "off-app", InstallAppOptions{Net: netCfg}); err != nil {
		t.Fatalf("InstallApp off-app v1: %v", err)
	}

	staleBackup := filepath.Join(home, "apps", "off-app.old.123456")
	if err := os.MkdirAll(staleBackup, 0o700); err != nil {
		t.Fatalf("mkdir staleBackup: %v", err)
	}
	if err := os.WriteFile(filepath.Join(staleBackup, "stale.bin"), []byte("old-bytes"), 0o600); err != nil {
		t.Fatalf("write stale.bin: %v", err)
	}
	applyReadonlyTree(staleBackup)

	fetches = map[string]int{}
	res, err := UpdateApps(home, UpdateAppsOptions{Net: netCfg})
	if err != nil {
		t.Fatalf("UpdateApps unchanged: %v", err)
	}
	if len(res.Updated) != 0 || len(res.Unchanged) != 1 || res.Unchanged[0] != "off-app" {
		t.Fatalf("unexpected UpdateApps result: %#v", res)
	}
	if _, err := os.Stat(staleBackup); !os.IsNotExist(err) {
		t.Errorf("expected stale backup %s to be pruned for unchanged app, stat err = %v", staleBackup, err)
	}
	if fetches["https://cdn.example.test/apps/off-app/app.json"] != 0 || fetches["https://cdn.example.test/apps/off-app/run.sh"] != 0 {
		t.Errorf("expected zero manifest/script fetches when unchanged, got %#v", fetches)
	}
}
