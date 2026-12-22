package runtime

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func makeTestUpgradeFixture(t *testing.T, tag string, binContent string) (string, []byte, map[string][]byte) {
	t.Helper()
	plat := CurrentPlatform("", "")
	archiveName := "delivery-gate-" + plat + ".zip"
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	w, err := zw.Create("delivery-gate")
	if err != nil {
		t.Fatalf("zip create: %v", err)
	}
	if _, err := w.Write([]byte(binContent)); err != nil {
		t.Fatalf("zip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
	zipBytes := zipBuf.Bytes()
	checksumTxt := []byte(shaHex(zipBytes) + "  " + archiveName + "\n")
	relBytes, err := json.Marshal(map[string]any{
		"tag_name": tag,
		"assets": []any{
			map[string]any{"name": archiveName, "browser_download_url": "https://rel.example.test/" + archiveName},
			map[string]any{"name": "SHA256SUMS.txt", "browser_download_url": "https://rel.example.test/SHA256SUMS.txt"},
		},
	})
	if err != nil {
		t.Fatalf("marshal release: %v", err)
	}
	urls := map[string][]byte{
		"https://rel.example.test/latest":         relBytes,
		"https://rel.example.test/" + archiveName: zipBytes,
		"https://rel.example.test/SHA256SUMS.txt": checksumTxt,
	}
	return archiveName, relBytes, urls
}

func writeInstalledApp(t *testing.T, home, name, source string, mf map[string]any, body []byte) map[string]any {
	t.Helper()
	appDir := filepath.Join(home, "apps", name)
	if err := os.MkdirAll(appDir, 0o700); err != nil {
		t.Fatalf("mkdir app %s: %v", name, err)
	}
	if body == nil {
		body = []byte("#!/bin/sh\necho ok\n")
	}
	if err := os.WriteFile(filepath.Join(appDir, "run.sh"), body, 0o700); err != nil {
		t.Fatalf("write run.sh for %s: %v", name, err)
	}
	mf["files"] = map[string]any{"run.sh": shaHex(body)}
	mfBytes, err := json.Marshal(mf)
	if err != nil {
		t.Fatalf("marshal manifest %s: %v", name, err)
	}
	if err := os.WriteFile(filepath.Join(appDir, "app.json"), mfBytes, 0o600); err != nil {
		t.Fatalf("write app.json for %s: %v", name, err)
	}
	return map[string]any{
		"name":        name,
		"version":     strVal(mf["version"]),
		"source":      source,
		"api_version": 1,
		"kind":        "script",
		"entrypoint":  "run.sh",
		"files": map[string]any{
			"app.json": shaHex(mfBytes),
			"run.sh":   shaHex(body),
		},
	}
}

func TestUpgradePreflightBlocksIncompatibleLocalApp(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	binDir := filepath.Join(home, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "delivery-gate"), []byte("old-binary"), 0o700); err != nil {
		t.Fatalf("write old binary: %v", err)
	}

	localEntry := writeInstalledApp(t, home, "my-local", "local", map[string]any{
		"schema":             1,
		"api_version":        1,
		"name":               "my-local",
		"version":            "1.0.0",
		"entrypoint":         "run.sh",
		"min_engine_version": "9.0.0",
	}, nil)
	lock := map[string]any{
		"schema":  1,
		"apps":    map[string]any{"my-local": localEntry},
		"presets": map[string]any{},
	}
	if _, err := WriteAppsLock(home, lock); err != nil {
		t.Fatalf("write lock: %v", err)
	}

	archiveName, _, urls := makeTestUpgradeFixture(t, "v2.5.0", "new-binary")
	var archiveFetched bool
	netCfg := MarketplaceNet{
		OfficialIndexURL: "https://cdn.example.test/index.json",
		HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
			if strings.HasSuffix(rawURL, archiveName) {
				archiveFetched = true
			}
			if b, ok := urls[rawURL]; ok {
				return b, nil
			}
			return nil, errors.New("404: " + rawURL)
		},
	}

	chk, err := Upgrade(home, UpgradeOptions{
		CurrentVersion: "2.0.0",
		CoreReleaseURL: "https://rel.example.test/latest",
		CheckOnly:      true,
		Net:            netCfg,
	})
	if err != nil {
		t.Fatalf("Upgrade --check unexpected error: %v", err)
	}
	if chk.OK {
		t.Fatalf("Upgrade --check expected OK=false when local app blocks upgrade, got %#v", chk)
	}
	if len(chk.BlockingApps) != 1 || chk.BlockingApps[0].Name != "my-local" {
		t.Fatalf("BlockingApps = %#v, want [my-local]", chk.BlockingApps)
	}
	if chk.Advice == "" {
		t.Errorf("expected non-empty advice for blocking local app")
	}
	if archiveFetched {
		t.Errorf("CheckOnly must not fetch archive")
	}

	_, upErr := Upgrade(home, UpgradeOptions{
		CurrentVersion: "2.0.0",
		CoreReleaseURL: "https://rel.example.test/latest",
		Net:            netCfg,
	})
	if upErr == nil {
		t.Fatalf("expected Upgrade to fail before replacing binary when local app is incompatible")
	}
	if !strings.Contains(upErr.Error(), "my-local") {
		t.Errorf("error %q should mention blocking app my-local", upErr.Error())
	}
	if archiveFetched {
		t.Errorf("blocked Upgrade must stop before downloading archive")
	}
	gotBin, err := os.ReadFile(filepath.Join(binDir, "delivery-gate"))
	if err != nil || string(gotBin) != "old-binary" {
		t.Fatalf("binary modified on blocked upgrade: (%q, %v)", string(gotBin), err)
	}
}

func TestUpgradePreflightAutoUpgradesCompatibleCatalogApp(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	binDir := filepath.Join(home, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "delivery-gate"), []byte("old-binary"), 0o700); err != nil {
		t.Fatalf("write old binary: %v", err)
	}

	oldEntry := writeInstalledApp(t, home, "demo-app", "official", map[string]any{
		"schema":             1,
		"api_version":        2,
		"name":               "demo-app",
		"version":            "1.0.0",
		"entrypoint":         "run.sh",
	}, nil)
	lock := map[string]any{
		"schema":  1,
		"apps":    map[string]any{"demo-app": oldEntry},
		"presets": map[string]any{},
	}
	if _, err := WriteAppsLock(home, lock); err != nil {
		t.Fatalf("write lock: %v", err)
	}

	newBody := []byte("#!/bin/sh\necho v2\n")
	newMF, _ := json.Marshal(map[string]any{
		"schema":             1,
		"api_version":        1,
		"name":               "demo-app",
		"version":            "2.0.0",
		"min_engine_version": "2.5.0",
		"entrypoint":         "run.sh",
		"files":              map[string]any{"run.sh": shaHex(newBody)},
	})
	idxBytes, _ := json.Marshal(map[string]any{
		"schema": 1,
		"apps": map[string]any{
			"demo-app": map[string]any{
				"version":            "2.0.0",
				"api_version":        1,
				"min_engine_version": "2.5.0",
				"manifest_url":       "apps/demo-app/app.json",
				"manifest_sha256":    shaHex(newMF),
			},
		},
	})

	_, _, urls := makeTestUpgradeFixture(t, "v2.5.0", "new-binary")
	urls["https://cdn.example.test/index.json"] = idxBytes
	urls["https://cdn.example.test/apps/demo-app/app.json"] = newMF
	urls["https://cdn.example.test/apps/demo-app/run.sh"] = newBody
	netCfg := MarketplaceNet{
		OfficialIndexURL: "https://cdn.example.test/index.json",
		HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
			if b, ok := urls[rawURL]; ok {
				return b, nil
			}
			return nil, errors.New("404: " + rawURL)
		},
	}

	chk, err := Upgrade(home, UpgradeOptions{
		CurrentVersion: "2.0.0",
		CoreReleaseURL: "https://rel.example.test/latest",
		CheckOnly:      true,
		Net:            netCfg,
	})
	if err != nil || !chk.OK {
		t.Fatalf("Upgrade --check = (%#v, %v), want OK=true", chk, err)
	}
	if len(chk.AutoUpgradeApps) != 1 || chk.AutoUpgradeApps[0] != "demo-app" {
		t.Fatalf("AutoUpgradeApps = %#v, want [demo-app]", chk.AutoUpgradeApps)
	}
	if len(chk.BlockingApps) != 0 {
		t.Fatalf("BlockingApps = %#v, want empty", chk.BlockingApps)
	}

	res, err := Upgrade(home, UpgradeOptions{
		CurrentVersion: "2.0.0",
		CoreReleaseURL: "https://rel.example.test/latest",
		Net:            netCfg,
	})
	if err != nil || !res.OK {
		t.Fatalf("Upgrade full = (%#v, %v)", res, err)
	}
	gotBin, err := os.ReadFile(filepath.Join(binDir, "delivery-gate"))
	if err != nil || string(gotBin) != "new-binary" {
		t.Fatalf("binary = (%q, %v), want new-binary", string(gotBin), err)
	}
	found := false
	for _, nm := range res.UpgradedApps {
		if nm == "demo-app" {
			found = true
		}
	}
	if !found {
		t.Errorf("UpgradedApps = %#v, expected demo-app", res.UpgradedApps)
	}
}

func TestUpgradeRollbackRestoresBinaryAndLockOnUpdateFailure(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	binDir := filepath.Join(home, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "delivery-gate"), []byte("old-binary"), 0o700); err != nil {
		t.Fatalf("write old binary: %v", err)
	}

	appEntry := writeInstalledApp(t, home, "demo-app", "official", map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        "demo-app",
		"version":     "1.0.0",
		"entrypoint":  "run.sh",
	}, nil)
	lock := map[string]any{
		"schema":  1,
		"apps":    map[string]any{"demo-app": appEntry},
		"presets": map[string]any{},
	}
	if _, err := WriteAppsLock(home, lock); err != nil {
		t.Fatalf("write lock: %v", err)
	}
	origLockBytes, err := os.ReadFile(filepath.Join(home, "apps.lock.json"))
	if err != nil {
		t.Fatalf("read orig lock: %v", err)
	}

	idxBytes, _ := json.Marshal(map[string]any{
		"schema": 1,
		"apps": map[string]any{
			"demo-app": map[string]any{
				"version":         "2.0.0",
				"api_version":     1,
				"manifest_url":    "apps/demo-app/app.json",
				"manifest_sha256": strings.Repeat("a", 64),
			},
		},
	})
	_, _, urls := makeTestUpgradeFixture(t, "v2.5.0", "new-binary")
	urls["https://cdn.example.test/index.json"] = idxBytes
	// Deliberately fail manifest download during post-upgrade Update after preflight succeeds.
	netCfg := MarketplaceNet{
		OfficialIndexURL: "https://cdn.example.test/index.json",
		HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
			if b, ok := urls[rawURL]; ok {
				return b, nil
			}
			return nil, errors.New("500: " + rawURL)
		},
	}

	res, err := Upgrade(home, UpgradeOptions{
		CurrentVersion: "2.0.0",
		CoreReleaseURL: "https://rel.example.test/latest",
		Net:            netCfg,
	})
	if err == nil {
		t.Fatalf("expected Upgrade error when post-upgrade update fails, got %#v", res)
	}
	if !res.RolledBack {
		t.Errorf("expected RolledBack=true after post-upgrade update failure, got %#v", res)
	}
	gotBin, readErr := os.ReadFile(filepath.Join(binDir, "delivery-gate"))
	if readErr != nil || string(gotBin) != "old-binary" {
		t.Fatalf("binary after rollback = (%q, %v), want old-binary", string(gotBin), readErr)
	}
	gotLock, lockErr := os.ReadFile(filepath.Join(home, "apps.lock.json"))
	if lockErr != nil || string(gotLock) != string(origLockBytes) {
		t.Fatalf("apps.lock.json after rollback changed: err=%v", lockErr)
	}
}

func TestUpgradeBinaryOnlySkipsPostUpgradeUpdate(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	binDir := filepath.Join(home, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "delivery-gate"), []byte("old-binary"), 0o700); err != nil {
		t.Fatalf("write old binary: %v", err)
	}

	appEntry := writeInstalledApp(t, home, "demo-app", "official", map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        "demo-app",
		"version":     "1.0.0",
		"entrypoint":  "run.sh",
	}, nil)
	lock := map[string]any{
		"schema":  1,
		"apps":    map[string]any{"demo-app": appEntry},
		"presets": map[string]any{},
	}
	if _, err := WriteAppsLock(home, lock); err != nil {
		t.Fatalf("write lock: %v", err)
	}

	_, _, urls := makeTestUpgradeFixture(t, "v2.5.0", "new-binary")
	var out, errBuf bytes.Buffer
	code := RunUpgradeCLI([]string{"--binary-only", "--release-url", "https://rel.example.test/latest", "--json"}, &out, &errBuf, SysCLIOptions{
		Env:            map[string]string{"DELIVERY_GATE_HOME": home},
		CurrentVersion: "2.0.0",
		Net: MarketplaceNet{
			OfficialIndexURL: "https://cdn.example.test/index.json",
			HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
				if b, ok := urls[rawURL]; ok {
					return b, nil
				}
				return nil, errors.New("unexpected fetch: " + rawURL)
			},
		},
	})
	if code != 0 {
		t.Fatalf("RunUpgradeCLI --binary-only code=%d out=%q err=%q", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), `"binary_only": true`) {
		t.Errorf("expected binary_only: true in JSON output, got %q", out.String())
	}
	gotBin, err := os.ReadFile(filepath.Join(binDir, "delivery-gate"))
	if err != nil || string(gotBin) != "new-binary" {
		t.Fatalf("binary = (%q, %v), want new-binary", string(gotBin), err)
	}
}

func TestUpgradePreflightBlocksIncompatibleInstalledPresets(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	binDir := filepath.Join(home, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "delivery-gate"), []byte("old-binary"), 0o700); err != nil {
		t.Fatalf("write old binary: %v", err)
	}

	flatRel := "presets/prov/flat.json"
	flatBody, err := json.Marshal(map[string]any{
		"version":            "1.0.0",
		"min_engine_version": "9.0.0",
	})
	if err != nil {
		t.Fatalf("marshal flat preset: %v", err)
	}
	flatFull := filepath.Join(home, filepath.FromSlash(flatRel))
	if err := os.MkdirAll(filepath.Dir(flatFull), 0o700); err != nil {
		t.Fatalf("mkdir flat preset dir: %v", err)
	}
	if err := os.WriteFile(flatFull, flatBody, 0o600); err != nil {
		t.Fatalf("write flat preset: %v", err)
	}

	dirRel := "presets/prov/dir/preset.json"
	dirBody, err := json.Marshal(map[string]any{
		"version":            "1.0.0",
		"min_engine_version": "8.0.0",
	})
	if err != nil {
		t.Fatalf("marshal dir preset: %v", err)
	}
	dirFull := filepath.Join(home, filepath.FromSlash(dirRel))
	if err := os.MkdirAll(filepath.Dir(dirFull), 0o700); err != nil {
		t.Fatalf("mkdir dir preset dir: %v", err)
	}
	if err := os.WriteFile(dirFull, dirBody, 0o600); err != nil {
		t.Fatalf("write dir preset: %v", err)
	}

	lock := map[string]any{
		"schema": 1,
		"apps":   map[string]any{},
		"presets": map[string]any{
			"prov/flat": map[string]any{
				"version":      "1.0.0",
				"source":       "official",
				"path":         flatRel,
				"sha256":       shaHex(flatBody),
				"installed_at": "2026-12-22T00:00:00Z",
			},
			"prov/dir": map[string]any{
				"version":      "1.0.0",
				"source":       "official",
				"path":         dirRel,
				"sha256":       shaHex(dirBody),
				"installed_at": "2026-12-22T00:00:00Z",
				"files":        map[string]any{"preset.json": shaHex(dirBody)},
			},
		},
	}
	if _, err := WriteAppsLock(home, lock); err != nil {
		t.Fatalf("write lock: %v", err)
	}

	archiveName, _, urls := makeTestUpgradeFixture(t, "v2.5.0", "new-binary")
	var archiveFetched bool
	netCfg := MarketplaceNet{
		OfficialIndexURL: "https://cdn.example.test/index.json",
		HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
			if strings.HasSuffix(rawURL, archiveName) {
				archiveFetched = true
			}
			if b, ok := urls[rawURL]; ok {
				return b, nil
			}
			return nil, errors.New("404: " + rawURL)
		},
	}

	chk, err := Upgrade(home, UpgradeOptions{
		CurrentVersion: "2.0.0",
		CoreReleaseURL: "https://rel.example.test/latest",
		CheckOnly:      true,
		Net:            netCfg,
	})
	if err != nil {
		t.Fatalf("Upgrade --check unexpected error: %v", err)
	}
	if chk.OK {
		t.Fatalf("Upgrade --check expected OK=false for incompatible presets, got %#v", chk)
	}
	if len(chk.BlockingApps) != 2 || chk.BlockingApps[0].Name != "prov/dir" || chk.BlockingApps[1].Name != "prov/flat" {
		t.Fatalf("BlockingApps = %#v, want [prov/dir, prov/flat]", chk.BlockingApps)
	}
	if archiveFetched {
		t.Errorf("CheckOnly must not fetch archive")
	}

	_, upErr := Upgrade(home, UpgradeOptions{
		CurrentVersion: "2.0.0",
		CoreReleaseURL: "https://rel.example.test/latest",
		Net:            netCfg,
	})
	if upErr == nil {
		t.Fatalf("expected Upgrade to fail before replacing binary when presets are incompatible")
	}
	if archiveFetched {
		t.Errorf("blocked Upgrade must stop before downloading archive")
	}
	gotBin, readErr := os.ReadFile(filepath.Join(binDir, "delivery-gate"))
	if readErr != nil || string(gotBin) != "old-binary" {
		t.Fatalf("binary modified on blocked preset upgrade: (%q, %v)", string(gotBin), readErr)
	}
}
