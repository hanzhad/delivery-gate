package runtime

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	goruntime "runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hanzhad/delivery-gate/internal/core"
)

func TestResolveCoreReleaseURLAndSetupAndDoctor(t *testing.T) {
	u, err := ResolveCoreReleaseURL("", map[string]string{})
	if err != nil || u != CoreReleaseAPI {
		t.Fatalf("default release URL = (%q, %v)", u, err)
	}
	u, err = ResolveCoreReleaseURL("", map[string]string{"DELIVERY_GATE_RELEASE_URL": "https://rel.example.test/latest"})
	if err != nil || u != "https://rel.example.test/latest" {
		t.Fatalf("env release URL = (%q, %v)", u, err)
	}
	_, badURL := ResolveCoreReleaseURL("ftp://bad.example/rel", nil)
	assertMktErr(t, badURL, "TRUST_ERROR")

	tmp := t.TempDir()
	home := filepath.Join(tmp, "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	scriptBody := []byte("#!/bin/sh\necho ok\n")
	mfBytes, _ := json.Marshal(map[string]any{
		"schema": 1, "api_version": 1, "name": "core-app", "version": "1.0.0",
		"entrypoint": "run.sh", "files": map[string]any{"run.sh": shaHex(scriptBody)},
	})
	presetBody := []byte(`{"version":4,"roles":{}}`)
	idxBytes, _ := json.Marshal(map[string]any{
		"schema":          1,
		"default_apps":    []any{"core-app"},
		"default_presets": []any{"base"},
		"apps": map[string]any{
			"core-app": map[string]any{
				"version": "1.0.0", "manifest_url": "apps/core-app/app.json", "manifest_sha256": shaHex(mfBytes),
			},
		},
		"presets": map[string]any{
			"base": map[string]any{"version": "1.0.0", "url": "presets/base.json", "sha256": shaHex(presetBody)},
		},
	})
	urls := map[string][]byte{
		"https://cdn.example.test/index.json":             idxBytes,
		"https://cdn.example.test/apps/core-app/app.json": mfBytes,
		"https://cdn.example.test/apps/core-app/run.sh":   scriptBody,
		"https://cdn.example.test/presets/base.json":      presetBody,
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

	setupRes, err := Setup(home, SetupOptions{Net: netCfg})
	if err != nil || !setupRes.OK || len(setupRes.Apps) != 1 || setupRes.Apps[0] != "core-app" || len(setupRes.Presets) != 1 || setupRes.Presets[0] != "official/base" {
		t.Fatalf("Setup = (%#v, %v)", setupRes, err)
	}

	// Doctor passes with binary warning, then passes cleanly once binary exists.
	doc1 := Doctor(home)
	if !doc1.OK {
		t.Fatalf("Doctor on clean home failed: %#v", doc1)
	}
	binName := "delivery-gate"
	if goruntime.GOOS == "windows" {
		binName = "delivery-gate.exe"
	}
	binPath := filepath.Join(home, "bin", binName)
	if err := os.MkdirAll(filepath.Dir(binPath), 0o700); err != nil {
		t.Fatalf("mkdir bin: %v", err)
	}
	if err := os.WriteFile(binPath, []byte("bin"), 0o700); err != nil {
		t.Fatalf("write bin: %v", err)
	}
	doc2 := Doctor(home)
	if !doc2.OK || len(doc2.Actions) != 0 {
		t.Fatalf("Doctor with binary = %#v, want OK with 0 actions", doc2)
	}

	// Doctor accepts 0600 global .env and rejects invalid directory global .env.
	envFile := filepath.Join(home, ".env")
	if err := os.WriteFile(envFile, []byte("X=1\n"), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	if docEnv := Doctor(home); !docEnv.OK {
		t.Errorf("Doctor with 0600 global .env should pass, got %#v", docEnv)
	}
	_ = os.Remove(envFile)
	if err := os.Mkdir(envFile, 0o700); err != nil {
		t.Fatalf("mkdir .env: %v", err)
	}
	if docEnv := Doctor(home); docEnv.OK {
		t.Errorf("Doctor with directory global .env should fail, got %#v", docEnv)
	}
	_ = os.RemoveAll(envFile)

	snap, err := ReadAppsLockSnapshot(home)
	if err != nil {
		t.Fatalf("ReadAppsLockSnapshot: %v", err)
	}
	coreAppDir, err := snap.AppDir("core-app")
	if err != nil {
		t.Fatalf("snap.AppDir(core-app): %v", err)
	}
	runPath := filepath.Join(coreAppDir, "run.sh")
	_ = ClearReadonly(runPath)
	if err := os.WriteFile(runPath, []byte("tampered"), 0o600); err != nil {
		t.Fatalf("tamper run.sh: %v", err)
	}
	if docTamper := Doctor(home); docTamper.OK {
		t.Errorf("Doctor with tampered app should fail, got %#v", docTamper)
	}
}

func TestUpgradeCheckOnlyFullUpgradeAndWindowsSafeReplace(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	plat := CurrentPlatform("", "")
	archiveName := "delivery-gate-" + plat + ".zip"
	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	w, _ := zw.Create("delivery-gate")
	_, _ = w.Write([]byte("new-binary"))
	_ = zw.Close()
	zipBytes := zipBuf.Bytes()
	checksumTxt := []byte(shaHex(zipBytes) + "  " + archiveName + "\n")

	relBytes, _ := json.Marshal(map[string]any{
		"tag_name": "v2.5.0",
		"assets": []any{
			map[string]any{"name": archiveName, "browser_download_url": "https://rel.example.test/" + archiveName},
			map[string]any{"name": "SHA256SUMS.txt", "browser_download_url": "https://rel.example.test/SHA256SUMS.txt"},
		},
	})
	urls := map[string][]byte{
		"https://rel.example.test/latest":         relBytes,
		"https://rel.example.test/" + archiveName: zipBytes,
		"https://rel.example.test/SHA256SUMS.txt": checksumTxt,
	}
	var archiveFetched bool
	netCfg := MarketplaceNet{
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

	// CheckOnly mode (A-12) must not download archive or modify files.
	chk, err := Upgrade(home, UpgradeOptions{
		CurrentVersion: "2.0.0",
		CoreReleaseURL: "https://rel.example.test/latest",
		CheckOnly:      true,
		Net:            netCfg,
	})
	if err != nil || !chk.OK || !chk.UpdateAvailable || chk.LatestVersion != "2.5.0" || chk.Platform != plat {
		t.Fatalf("Upgrade CheckOnly = (%#v, %v)", chk, err)
	}
	if archiveFetched {
		t.Errorf("CheckOnly must not download archive")
	}

	// Pre-populate old binary and simulate PermissionError on first replace to test Windows-safe .old rotation.
	binDir := filepath.Join(home, "bin")
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		t.Fatalf("mkdir binDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(binDir, "delivery-gate"), []byte("old-binary"), 0o700); err != nil {
		t.Fatalf("write old binary: %v", err)
	}
	firstReplace := true
	upRes, err := Upgrade(home, UpgradeOptions{
		CurrentVersion: "2.0.0",
		CoreReleaseURL: "https://rel.example.test/latest",
		Net:            netCfg,
		ReplaceFn: func(oldPath, newPath string) error {
			if firstReplace && filepath.Base(newPath) == "delivery-gate" {
				firstReplace = false
				return os.ErrPermission
			}
			return os.Rename(oldPath, newPath)
		},
	})
	if err != nil || !upRes.OK || upRes.LatestVersion != "2.5.0" {
		t.Fatalf("Upgrade full = (%#v, %v)", upRes, err)
	}
	gotBin, err := os.ReadFile(filepath.Join(binDir, "delivery-gate"))
	if err != nil || string(gotBin) != "new-binary" {
		t.Fatalf("upgraded binary = (%q, %v), want new-binary", string(gotBin), err)
	}

	// Bad checksum -> TAMPER_DETECTED.
	urls["https://rel.example.test/SHA256SUMS.txt"] = []byte(strings.Repeat("0", 64) + "  " + archiveName + "\n")
	_, badSHA := Upgrade(home, UpgradeOptions{
		CurrentVersion: "2.0.0",
		CoreReleaseURL: "https://rel.example.test/latest",
		Net:            netCfg,
	})
	assertMktErr(t, badSHA, "TAMPER_DETECTED")
}

func TestUpgradeRejectsPathTraversalInAssetName(t *testing.T) {
	home := filepath.Join(t.TempDir(), "dg-home")
	plat := CurrentPlatform("", "")
	badAsset := "../evil-" + plat + ".zip"
	relBytes, _ := json.Marshal(map[string]any{
		"tag_name": "v2.5.0",
		"assets": []any{
			map[string]any{"name": badAsset, "browser_download_url": "https://rel.example.test/evil.zip"},
			map[string]any{"name": "SHA256SUMS.txt", "browser_download_url": "https://rel.example.test/SHA256SUMS.txt"},
		},
	})
	_, err := Upgrade(home, UpgradeOptions{
		CurrentVersion: "2.0.0",
		CoreReleaseURL: "https://rel.example.test/latest",
		Net: MarketplaceNet{
			HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
				if rawURL == "https://rel.example.test/latest" {
					return relBytes, nil
				}
				return nil, errors.New("unexpected fetch: " + rawURL)
			},
		},
	})
	assertMktErr(t, err, "TAMPER_DETECTED")
}

func makeRequiredAppsSetupNet(t *testing.T) MarketplaceNet {
	t.Helper()
	scriptBody := []byte("#!/bin/sh\necho ok\n")
	sysGuardMF, _ := json.Marshal(map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        "sys-guard",
		"version":     "1.0.0",
		"kind":        "guard",
		"provides":    []any{"guard"},
		"scopes":      []any{"global"},
		"default":     true,
		"required":    true,
		"guard":       map[string]any{"barriers": []any{"engine_perimeter"}},
	})
	projReqMF, _ := json.Marshal(map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        "proj-req",
		"version":     "1.0.0",
		"kind":        "guard",
		"provides":    []any{"guard"},
		"scopes":      []any{"project"},
		"required":    true,
		"guard":       map[string]any{"barriers": []any{"host_checkout_write"}},
	})
	extraAppMF, _ := json.Marshal(map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        "extra-app",
		"version":     "1.0.0",
		"entrypoint":  "run.sh",
		"files":       map[string]any{"run.sh": shaHex(scriptBody)},
	})
	idxBytes, _ := json.Marshal(map[string]any{
		"schema":        1,
		"required_apps": []any{"sys-guard", "proj-req"},
		"default_apps":  []any{"sys-guard", "extra-app"},
		"apps": map[string]any{
			"sys-guard": map[string]any{
				"version":         "1.0.0",
				"default":         true,
				"required":        true,
				"manifest_url":    "apps/sys-guard/app.json",
				"manifest_sha256": shaHex(sysGuardMF),
			},
			"proj-req": map[string]any{
				"version":         "1.0.0",
				"default":         false,
				"required":        true,
				"manifest_url":    "apps/proj-req/app.json",
				"manifest_sha256": shaHex(projReqMF),
			},
			"extra-app": map[string]any{
				"version":         "1.0.0",
				"default":         true,
				"required":        false,
				"manifest_url":    "apps/extra-app/app.json",
				"manifest_sha256": shaHex(extraAppMF),
			},
		},
	})
	urls := map[string][]byte{
		"https://cdn.example.test/index.json":              idxBytes,
		"https://cdn.example.test/apps/sys-guard/app.json": sysGuardMF,
		"https://cdn.example.test/apps/proj-req/app.json":  projReqMF,
		"https://cdn.example.test/apps/extra-app/app.json": extraAppMF,
		"https://cdn.example.test/apps/extra-app/run.sh":   scriptBody,
	}
	return MarketplaceNet{
		OfficialIndexURL: "https://cdn.example.test/index.json",
		HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
			if b, ok := urls[rawURL]; ok {
				return b, nil
			}
			return nil, errors.New("404: " + rawURL)
		},
	}
}

func TestSetupInstallsRequiredAppsAndAutoEnablesGlobalScope(t *testing.T) {
	netCfg := makeRequiredAppsSetupNet(t)

	// Even when opts.Apps explicitly requests another app, Setup must still install required_apps
	// and auto-enable global-scoped required apps in $DELIVERY_GATE_HOME/config.json.
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	res, err := Setup(home, SetupOptions{Apps: []string{"extra-app"}, Net: netCfg})
	if err != nil || !res.OK {
		t.Fatalf("Setup(opts.Apps=[extra-app]) = (%#v, %v)", res, err)
	}
	for _, wantApp := range []string{"extra-app", "sys-guard", "proj-req"} {
		if !slices.Contains(res.Apps, wantApp) {
			t.Errorf("Setup result apps %v missing %q", res.Apps, wantApp)
		}
	}

	hc, err := LoadHomeConfig(home)
	if err != nil {
		t.Fatalf("LoadHomeConfig: %v", err)
	}
	sgCfg, ok := hc.Apps["sys-guard"].(map[string]any)
	if !ok || sgCfg["enabled"] != true {
		t.Errorf("home config apps[sys-guard] = %#v, want enabled=true", hc.Apps["sys-guard"])
	}
	if _, hasProjReq := hc.Apps["proj-req"]; hasProjReq {
		t.Errorf("project-only required app proj-req should not be enabled in home config: %#v", hc.Apps["proj-req"])
	}
	if _, hasExtra := hc.Apps["extra-app"]; hasExtra {
		t.Errorf("non-global non-required extra-app should not be enabled in home config: %#v", hc.Apps["extra-app"])
	}

	// Default Setup (empty opts.Apps) deduplicates apps appearing in both required_apps and default_apps.
	homeDefault := filepath.Join(t.TempDir(), "dg-home-default")
	t.Cleanup(func() { _ = ClearReadonlyTree(homeDefault) })
	resDef, err := Setup(homeDefault, SetupOptions{Net: netCfg})
	if err != nil || !resDef.OK {
		t.Fatalf("Setup(default) = (%#v, %v)", resDef, err)
	}
	if len(resDef.Apps) != 3 {
		t.Errorf("Setup(default) apps = %v, want 3 deduplicated apps", resDef.Apps)
	}
	hcDef, err := LoadHomeConfig(homeDefault)
	if err != nil {
		t.Fatalf("LoadHomeConfig(default): %v", err)
	}
	if sgDef, ok := hcDef.Apps["sys-guard"].(map[string]any); !ok || sgDef["enabled"] != true {
		t.Errorf("default Setup home config apps[sys-guard] = %#v, want enabled=true", hcDef.Apps["sys-guard"])
	}
}

func TestSetupPreservesExplicitOwnerDisabledRequiredApp(t *testing.T) {
	netCfg := makeRequiredAppsSetupNet(t)
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	if _, err := Setup(home, SetupOptions{Net: netCfg}); err != nil {
		t.Fatalf("initial Setup: %v", err)
	}
	if _, _, err := SaveHomeConfig(home, map[string]any{
		"version": core.ConfigVersion,
		"apps": map[string]any{
			"sys-guard": map[string]any{"enabled": false},
		},
	}); err != nil {
		t.Fatalf("SaveHomeConfig(disable sys-guard): %v", err)
	}

	if _, err := Setup(home, SetupOptions{Net: netCfg}); err != nil {
		t.Fatalf("re-run Setup: %v", err)
	}
	hc, err := LoadHomeConfig(home)
	if err != nil {
		t.Fatalf("LoadHomeConfig: %v", err)
	}
	sgCfg, ok := hc.Apps["sys-guard"].(map[string]any)
	if !ok || sgCfg["enabled"] != false {
		t.Fatalf("re-run Setup overwrote owner disable: apps[sys-guard] = %#v, want enabled=false", hc.Apps["sys-guard"])
	}
}
