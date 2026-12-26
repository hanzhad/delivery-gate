package runtime

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/hanzhad/delivery-gate/internal/core"
)

type s4CatalogFixture struct {
	home     string
	stateDir string
	projDir  string
	urls     map[string][]byte
	netCfg   MarketplaceNet
}

func makeScriptAppArtifacts(name, version, body string, extraManifest map[string]any) (mfBytes, scriptBytes []byte) {
	scriptBytes = []byte("#!/bin/sh\n" + body + "\n")
	mf := map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        name,
		"version":     version,
		"provides":    []any{"hooks"},
		"entrypoint":  "run.sh",
		"files":       map[string]any{"run.sh": shaHex(scriptBytes)},
	}
	for k, v := range extraManifest {
		mf[k] = v
	}
	mfBytes, _ = json.Marshal(mf)
	return mfBytes, scriptBytes
}

func makeAppIndexEntry(name, version string, mfBytes []byte) map[string]any {
	return map[string]any{
		"version":         version,
		"api_version":     1,
		"manifest_url":    fmt.Sprintf("https://cdn.example.test/apps/%s/app.json", name),
		"manifest_sha256": shaHex(mfBytes),
	}
}

func putAppArtifactURLs(urls map[string][]byte, name string, mfBytes, scriptBytes []byte) {
	urls[fmt.Sprintf("https://cdn.example.test/apps/%s/app.json", name)] = mfBytes
	urls[fmt.Sprintf("https://cdn.example.test/apps/%s/run.sh", name)] = scriptBytes
}

func readLockVersionsSnapshot(lockPath string) (apps map[string]string, presets map[string]string, ok bool) {
	raw, err := os.ReadFile(lockPath)
	if err != nil {
		return nil, nil, false
	}
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, nil, false
	}
	apps = map[string]string{}
	if am, has := doc["apps"].(map[string]any); has {
		for k, v := range am {
			if em, ok := v.(map[string]any); ok {
				apps[k] = strVal(em["version"])
			}
		}
	}
	presets = map[string]string{}
	if pm, has := doc["presets"].(map[string]any); has {
		for k, v := range pm {
			if em, ok := v.(map[string]any); ok {
				presets[k] = strVal(em["version"])
			}
		}
	}
	return apps, presets, true
}

func setupS4UpdateFixture(t *testing.T, onFetch func(rawURL string)) s4CatalogFixture {
	t.Helper()
	tmp := t.TempDir()
	home := filepath.Join(tmp, "dg-home")
	stateDir := filepath.Join(tmp, "dg-state")
	projDir := filepath.Join(tmp, "proj")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	for _, d := range []string{home, stateDir, filepath.Join(projDir, ".delivery-gate")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	existingMfV1, existingRunV1 := makeScriptAppArtifacts("existing-app", "1.0.0", "echo existing-v1", map[string]any{"provides": []any{"forge"}})
	presetV1 := []byte(`{"version":4,"roles":{}}`)

	idxV1, _ := json.Marshal(map[string]any{
		"schema": 1,
		"apps": map[string]any{
			"existing-app": makeAppIndexEntry("existing-app", "1.0.0", existingMfV1),
		},
		"presets": map[string]any{
			"base": map[string]any{
				"version": "1.0.0",
				"url":     "presets/base.json",
				"sha256":  shaHex(presetV1),
			},
		},
	})

	urls := map[string][]byte{
		"https://cdn.example.test/index.json":        idxV1,
		"https://cdn.example.test/presets/base.json": presetV1,
	}
	putAppArtifactURLs(urls, "existing-app", existingMfV1, existingRunV1)

	var mu sync.Mutex
	netCfg := MarketplaceNet{
		OfficialIndexURL: "https://cdn.example.test/index.json",
		HTTPGet: func(rawURL string, timeout time.Duration) ([]byte, error) {
			if onFetch != nil {
				onFetch(rawURL)
			}
			mu.Lock()
			data, ok := urls[rawURL]
			mu.Unlock()
			if !ok {
				return nil, errors.New("404: " + rawURL)
			}
			return slices.Clone(data), nil
		},
	}

	if _, err := InstallApp(home, "existing-app", InstallAppOptions{Net: netCfg}); err != nil {
		t.Fatalf("install existing-app v1: %v", err)
	}
	if _, err := InstallPreset(home, "official/base", InstallPresetOptions{Net: netCfg}); err != nil {
		t.Fatalf("install official/base v1: %v", err)
	}

	projCfg := `{"version":4,"repo":"owner/repo","presets":[{"app":"official","name":"base"}],"apps":{"existing-app":{"enabled":true}}}`
	if err := os.WriteFile(filepath.Join(projDir, ".delivery-gate", "config.json"), []byte(projCfg), 0o600); err != nil {
		t.Fatalf("write project config: %v", err)
	}
	if _, err := RecordKnownProject(stateDir, projDir, "owner/repo"); err != nil {
		t.Fatalf("record known project: %v", err)
	}

	return s4CatalogFixture{
		home:     home,
		stateDir: stateDir,
		projDir:  projDir,
		urls:     urls,
		netCfg:   netCfg,
	}
}

func advanceS4CatalogToV2(t *testing.T, urls map[string][]byte) {
	t.Helper()
	existingMfV2, existingRunV2 := makeScriptAppArtifacts("existing-app", "2.0.0", "echo existing-v2", map[string]any{"provides": []any{"forge"}})
	missingMfV1, missingRunV1 := makeScriptAppArtifacts("missing-app", "1.0.0", "echo missing-v1", nil)
	presetV2 := []byte(`{"version":4,"roles":{},"apps":{"missing-app":{"enabled":true}},"requires_apps":["missing-app"],"tags":["v2"]}`)

	idxV2, _ := json.Marshal(map[string]any{
		"schema": 1,
		"apps": map[string]any{
			"existing-app": makeAppIndexEntry("existing-app", "2.0.0", existingMfV2),
			"missing-app":  makeAppIndexEntry("missing-app", "1.0.0", missingMfV1),
		},
		"presets": map[string]any{
			"base": map[string]any{
				"version": "2.0.0",
				"url":     "presets/base.json",
				"sha256":  shaHex(presetV2),
			},
		},
	})

	urls["https://cdn.example.test/index.json"] = idxV2
	urls["https://cdn.example.test/presets/base.json"] = presetV2
	putAppArtifactURLs(urls, "existing-app", existingMfV2, existingRunV2)
	putAppArtifactURLs(urls, "missing-app", missingMfV1, missingRunV1)
}

func TestUpdateCommitsPresetAndAppsAtomicallyOnce(t *testing.T) {
	var (
		mu              sync.Mutex
		lockPath        string
		inconsistentMsg string
	)
	checkLockInvariant := func(ctx string) {
		apps, presets, ok := readLockVersionsSnapshot(lockPath)
		if !ok {
			return
		}
		if presets["official/base"] == "2.0.0" {
			if _, hasMissing := apps["missing-app"]; !hasMissing {
				mu.Lock()
				if inconsistentMsg == "" {
					inconsistentMsg = fmt.Sprintf("%s: official/base is v2.0.0 before missing-app exists in apps.lock.json (apps=%v)", ctx, apps)
				}
				mu.Unlock()
			}
			if apps["existing-app"] != "2.0.0" {
				mu.Lock()
				if inconsistentMsg == "" {
					inconsistentMsg = fmt.Sprintf("%s: official/base is v2.0.0 while existing-app is %q (want 2.0.0)", ctx, apps["existing-app"])
				}
				mu.Unlock()
			}
		}
	}

	var armed atomic.Bool
	fx := setupS4UpdateFixture(t, func(rawURL string) {
		if armed.Load() && (strings.Contains(rawURL, "/apps/missing-app/") || strings.Contains(rawURL, "/apps/existing-app/")) {
			checkLockInvariant("HTTPGet(" + rawURL + ")")
		}
	})
	lockPath = filepath.Join(fx.home, "apps.lock.json")
	advanceS4CatalogToV2(t, fx.urls)
	armed.Store(true)

	stopWatch := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-stopWatch:
				return
			default:
				checkLockInvariant("watcher")
			}
		}
	}()

	res, err := Update(fx.home, UpdateOptions{
		CurrentVersion: "1.0.0",
		StateDir:       fx.stateDir,
		Net:            fx.netCfg,
	})
	close(stopWatch)
	wg.Wait()

	if err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	if !res.OK {
		t.Fatalf("expected Update OK=true, got %+v", res)
	}
	if inconsistentMsg != "" {
		t.Fatalf("non-atomic lockfile state observed: %s", inconsistentMsg)
	}

	apps, presets, ok := readLockVersionsSnapshot(lockPath)
	if !ok {
		t.Fatalf("failed to read final apps.lock.json")
	}
	if presets["official/base"] != "2.0.0" {
		t.Fatalf("final official/base version = %q, want 2.0.0", presets["official/base"])
	}
	if apps["missing-app"] != "1.0.0" {
		t.Fatalf("final missing-app version = %q, want 1.0.0", apps["missing-app"])
	}
	if apps["existing-app"] != "2.0.0" {
		t.Fatalf("final existing-app version = %q, want 2.0.0", apps["existing-app"])
	}
}

func TestUpdatePreCommitAbortOnMissingAppFailure(t *testing.T) {
	fx := setupS4UpdateFixture(t, nil)
	advanceS4CatalogToV2(t, fx.urls)

	// Force missing-app artifact download to fail.
	baseGet := fx.netCfg.HTTPGet
	fx.netCfg.HTTPGet = func(rawURL string, timeout time.Duration) ([]byte, error) {
		if strings.Contains(rawURL, "/apps/missing-app/run.sh") {
			return nil, errors.New("simulated network failure downloading missing-app")
		}
		return baseGet(rawURL, timeout)
	}

	lockPath := filepath.Join(fx.home, "apps.lock.json")
	beforeBytes, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read lock before Update: %v", err)
	}

	if _, err := Update(fx.home, UpdateOptions{
		CurrentVersion: "1.0.0",
		StateDir:       fx.stateDir,
		Net:            fx.netCfg,
	}); err == nil {
		t.Fatalf("expected Update to fail when missing-app download fails")
	}

	afterBytes, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read lock after failed Update: %v", err)
	}
	if !bytes.Equal(beforeBytes, afterBytes) {
		t.Fatalf("apps.lock.json changed on pre-commit abort:\nbefore: %s\nafter:  %s", string(beforeBytes), string(afterBytes))
	}
}

func TestUpdateConcurrentSnapshotReadsNoTamperOrMissing(t *testing.T) {
	var armed atomic.Bool
	fx := setupS4UpdateFixture(t, func(rawURL string) {
		if armed.Load() && strings.Contains(rawURL, "/apps/") {
			time.Sleep(5 * time.Millisecond)
		}
	})
	advanceS4CatalogToV2(t, fx.urls)
	armed.Store(true)

	stop := make(chan struct{})
	var (
		wg         sync.WaitGroup
		mu         sync.Mutex
		errs       []string
		totalReads atomic.Int64
	)
	recordErr := func(msg string) {
		mu.Lock()
		if len(errs) < 20 {
			errs = append(errs, msg)
		}
		mu.Unlock()
	}

	for g := 0; g < 4; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				snap, err := ReadAppsLockSnapshot(fx.home)
				if err != nil {
					recordErr(fmt.Sprintf("g%d ReadAppsLockSnapshot: %v", id, err))
					continue
				}
				for _, nm := range snap.AppNames() {
					if _, err := snap.VerifyApp(nm); err != nil {
						recordErr(fmt.Sprintf("g%d VerifyApp(%s): %v", id, nm, err))
					}
				}
				if _, err := snap.VerifyPreset("official", "base", nil); err != nil {
					recordErr(fmt.Sprintf("g%d VerifyPreset(official/base): %v", id, err))
				}
				rawLock := snap.RawClone()
				_, err = core.LoadConfig(fx.projDir, core.ParseOptions{
					PresetLoader: func(app, name string) (map[string]any, error) {
						return LoadVerifiedPreset(fx.home, app, name, rawLock, nil)
					},
					AppManifestLoader: func(app string) (map[string]any, error) {
						return LoadVerifiedAppManifest(fx.home, app, rawLock)
					},
				})
				if err != nil {
					recordErr(fmt.Sprintf("g%d core.LoadConfig: %v", id, err))
				}
				totalReads.Add(1)
			}
		}(g)
	}

	// Give readers a chance to warm up before starting Update.
	time.Sleep(10 * time.Millisecond)
	_, upErr := Update(fx.home, UpdateOptions{
		CurrentVersion: "1.0.0",
		StateDir:       fx.stateDir,
		Net:            fx.netCfg,
	})
	close(stop)
	wg.Wait()

	if upErr != nil {
		t.Fatalf("Update failed: %v", upErr)
	}
	if totalReads.Load() == 0 {
		t.Fatalf("expected concurrent reader goroutines to complete reads")
	}
	if len(errs) > 0 {
		t.Fatalf("concurrent snapshot read failures (%d/%d reads):\n%s", len(errs), totalReads.Load(), strings.Join(errs, "\n"))
	}
}

func TestUpdateAppsBatchCommitsSingleLockWrite(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	lockPath := filepath.Join(home, "apps.lock.json")

	aMf1, aRun1 := makeScriptAppArtifacts("app-a", "1.0.0", "echo a1", nil)
	bMf1, bRun1 := makeScriptAppArtifacts("app-b", "1.0.0", "echo b1", nil)
	idxV1, _ := json.Marshal(map[string]any{
		"schema": 1,
		"apps": map[string]any{
			"app-a": makeAppIndexEntry("app-a", "1.0.0", aMf1),
			"app-b": makeAppIndexEntry("app-b", "1.0.0", bMf1),
		},
		"presets": map[string]any{},
	})
	urls := map[string][]byte{"https://cdn.example.test/index.json": idxV1}
	putAppArtifactURLs(urls, "app-a", aMf1, aRun1)
	putAppArtifactURLs(urls, "app-b", bMf1, bRun1)

	var (
		armed        atomic.Bool
		mu           sync.Mutex
		partialState string
	)
	checkNoPartial := func(ctx string) {
		apps, _, ok := readLockVersionsSnapshot(lockPath)
		if !ok {
			return
		}
		if apps["app-a"] != apps["app-b"] {
			mu.Lock()
			if partialState == "" {
				partialState = fmt.Sprintf("%s: partial apps update observed (app-a=%q, app-b=%q)", ctx, apps["app-a"], apps["app-b"])
			}
			mu.Unlock()
		}
	}

	netCfg := MarketplaceNet{
		OfficialIndexURL: "https://cdn.example.test/index.json",
		HTTPGet: func(rawURL string, timeout time.Duration) ([]byte, error) {
			if armed.Load() && strings.Contains(rawURL, "/apps/app-b/") {
				checkNoPartial("HTTPGet(" + rawURL + ")")
			}
			data, ok := urls[rawURL]
			if !ok {
				return nil, errors.New("404: " + rawURL)
			}
			return slices.Clone(data), nil
		},
	}

	if _, err := InstallApp(home, "app-a", InstallAppOptions{Net: netCfg}); err != nil {
		t.Fatalf("install app-a: %v", err)
	}
	if _, err := InstallApp(home, "app-b", InstallAppOptions{Net: netCfg}); err != nil {
		t.Fatalf("install app-b: %v", err)
	}

	aMf2, aRun2 := makeScriptAppArtifacts("app-a", "2.0.0", "echo a2", nil)
	bMf2, bRun2 := makeScriptAppArtifacts("app-b", "2.0.0", "echo b2", nil)
	idxV2, _ := json.Marshal(map[string]any{
		"schema": 1,
		"apps": map[string]any{
			"app-a": makeAppIndexEntry("app-a", "2.0.0", aMf2),
			"app-b": makeAppIndexEntry("app-b", "2.0.0", bMf2),
		},
		"presets": map[string]any{},
	})
	urls["https://cdn.example.test/index.json"] = idxV2
	putAppArtifactURLs(urls, "app-a", aMf2, aRun2)
	putAppArtifactURLs(urls, "app-b", bMf2, bRun2)

	armed.Store(true)
	res, err := UpdateApps(home, UpdateAppsOptions{CurrentVersion: "1.0.0", Net: netCfg})
	if err != nil {
		t.Fatalf("UpdateApps: %v", err)
	}
	if len(res.Updated) != 2 {
		t.Fatalf("expected 2 updated apps, got %d (%v)", len(res.Updated), res.Updated)
	}
	if partialState != "" {
		t.Fatalf("UpdateApps did not batch commits: %s", partialState)
	}
	apps, _, ok := readLockVersionsSnapshot(lockPath)
	if !ok || apps["app-a"] != "2.0.0" || apps["app-b"] != "2.0.0" {
		t.Fatalf("expected both apps at 2.0.0, got %v", apps)
	}
}

func TestUpdatePresetsBatchCommitsSingleLockWrite(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	lockPath := filepath.Join(home, "apps.lock.json")

	pA1 := []byte(`{"version":4,"roles":{},"tags":["a1"]}`)
	pB1 := []byte(`{"version":4,"roles":{},"tags":["b1"]}`)
	idxV1, _ := json.Marshal(map[string]any{
		"schema": 1,
		"apps":   map[string]any{},
		"presets": map[string]any{
			"preset-a": map[string]any{"version": "1.0.0", "url": "presets/preset-a.json", "sha256": shaHex(pA1)},
			"preset-b": map[string]any{"version": "1.0.0", "url": "presets/preset-b.json", "sha256": shaHex(pB1)},
		},
	})
	urls := map[string][]byte{
		"https://cdn.example.test/index.json":            idxV1,
		"https://cdn.example.test/presets/preset-a.json": pA1,
		"https://cdn.example.test/presets/preset-b.json": pB1,
	}

	var (
		armed        atomic.Bool
		mu           sync.Mutex
		partialState string
	)
	checkNoPartial := func(ctx string) {
		_, presets, ok := readLockVersionsSnapshot(lockPath)
		if !ok {
			return
		}
		if presets["official/preset-a"] != presets["official/preset-b"] {
			mu.Lock()
			if partialState == "" {
				partialState = fmt.Sprintf("%s: partial presets update observed (preset-a=%q, preset-b=%q)", ctx, presets["official/preset-a"], presets["official/preset-b"])
			}
			mu.Unlock()
		}
	}

	netCfg := MarketplaceNet{
		OfficialIndexURL: "https://cdn.example.test/index.json",
		HTTPGet: func(rawURL string, timeout time.Duration) ([]byte, error) {
			if armed.Load() && strings.Contains(rawURL, "presets/preset-b.json") {
				checkNoPartial("HTTPGet(" + rawURL + ")")
			}
			data, ok := urls[rawURL]
			if !ok {
				return nil, errors.New("404: " + rawURL)
			}
			return slices.Clone(data), nil
		},
	}

	if _, err := InstallPreset(home, "official/preset-a", InstallPresetOptions{Net: netCfg}); err != nil {
		t.Fatalf("install preset-a: %v", err)
	}
	if _, err := InstallPreset(home, "official/preset-b", InstallPresetOptions{Net: netCfg}); err != nil {
		t.Fatalf("install preset-b: %v", err)
	}

	pA2 := []byte(`{"version":4,"roles":{},"tags":["a2"]}`)
	pB2 := []byte(`{"version":4,"roles":{},"tags":["b2"]}`)
	idxV2, _ := json.Marshal(map[string]any{
		"schema": 1,
		"apps":   map[string]any{},
		"presets": map[string]any{
			"preset-a": map[string]any{"version": "2.0.0", "url": "presets/preset-a.json", "sha256": shaHex(pA2)},
			"preset-b": map[string]any{"version": "2.0.0", "url": "presets/preset-b.json", "sha256": shaHex(pB2)},
		},
	})
	urls["https://cdn.example.test/index.json"] = idxV2
	urls["https://cdn.example.test/presets/preset-a.json"] = pA2
	urls["https://cdn.example.test/presets/preset-b.json"] = pB2

	armed.Store(true)
	res, err := UpdatePresets(home, UpdatePresetsOptions{CurrentVersion: "1.0.0", Net: netCfg})
	if err != nil {
		t.Fatalf("UpdatePresets: %v", err)
	}
	if len(res.UpdatedPresets) != 2 {
		t.Fatalf("expected 2 updated presets, got %d (%v)", len(res.UpdatedPresets), res.UpdatedPresets)
	}
	if partialState != "" {
		t.Fatalf("UpdatePresets did not batch commits: %s", partialState)
	}
	_, presets, ok := readLockVersionsSnapshot(lockPath)
	if !ok || presets["official/preset-a"] != "2.0.0" || presets["official/preset-b"] != "2.0.0" {
		t.Fatalf("expected both presets at 2.0.0, got %v", presets)
	}
}

func TestUpgradeHelpersUseRevisionDirAndValidatedWrite(t *testing.T) {
	t.Run("LoadInstalledAppMetaReadsRevisionDir", func(t *testing.T) {
		home := filepath.Join(t.TempDir(), "dg-home")
		t.Cleanup(func() { _ = ClearReadonlyTree(home) })
		if err := os.MkdirAll(home, 0o700); err != nil {
			t.Fatalf("mkdir home: %v", err)
		}

		mfJSON := `{"schema":1,"api_version":1,"name":"rev-meta-app","version":"1.0.0","min_engine_version":"9.0.0","entrypoint":"run.sh"}`
		_, ent := stageVersionedAppForTest(t, home, "rev-meta-app", map[string]string{
			"app.json": mfJSON,
			"run.sh":   "#!/bin/sh\nexit 0\n",
		})
		if _, err := UpdateAppsLock(home, func(d map[string]any) error {
			d["apps"].(map[string]any)["rev-meta-app"] = ent
			return nil
		}); err != nil {
			t.Fatalf("UpdateAppsLock: %v", err)
		}
		if pathExists(filepath.Join(home, "apps", "rev-meta-app", "app.json")) {
			t.Fatalf("legacy app.json must not exist")
		}

		meta := loadInstalledAppMeta(home, "rev-meta-app", ent)
		if got := strVal(meta["min_engine_version"]); got != "9.0.0" {
			t.Fatalf("loadInstalledAppMeta min_engine_version = %q, want 9.0.0 (must read from revision dir)", got)
		}

		_, blocking, _ := preflightUpgradeCompat(home, "1.0.0", MarketplaceNet{Offline: true})
		found := false
		for _, b := range blocking {
			if b.Name == "rev-meta-app" {
				found = true
			}
		}
		if !found {
			t.Fatalf("preflightUpgradeCompat did not block incompatible rev-meta-app; blocking=%+v", blocking)
		}
	})

	t.Run("RestoreUpgradeBackupValidatesLockBytes", func(t *testing.T) {
		tmp := t.TempDir()
		home := filepath.Join(tmp, "dg-home")
		binDir := filepath.Join(tmp, "bin")
		backupDir := filepath.Join(tmp, "backup")
		t.Cleanup(func() { _ = ClearReadonlyTree(home) })
		for _, d := range []string{home, binDir, backupDir} {
			if err := os.MkdirAll(d, 0o700); err != nil {
				t.Fatalf("mkdir %s: %v", d, err)
			}
		}

		validLock := map[string]any{"schema": 1, "apps": map[string]any{}, "presets": map[string]any{}}
		if _, err := WriteAppsLock(home, validLock); err != nil {
			t.Fatalf("WriteAppsLock valid: %v", err)
		}
		lockPath := filepath.Join(home, "apps.lock.json")
		beforeBytes, err := os.ReadFile(lockPath)
		if err != nil {
			t.Fatalf("read valid lock: %v", err)
		}

		invalidBytes := []byte(`{"invalid":"not-a-valid-lock"}`)
		restoreUpgradeBackup(home, binDir, backupDir, false, invalidBytes, true, "", "", nil)

		afterBytes, err := os.ReadFile(lockPath)
		if err != nil {
			t.Fatalf("read lock after restore: %v", err)
		}
		if !bytes.Equal(beforeBytes, afterBytes) {
			t.Fatalf("restoreUpgradeBackup bypassed validateLock and wrote invalid bytes: %s", string(afterBytes))
		}
	})
}
