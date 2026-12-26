package runtime

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/hanzhad/delivery-gate/internal/core"
)

func dg3LockPresetEntry(t *testing.T, home, ref string) (map[string]any, bool) {
	t.Helper()
	lock, err := ReadAppsLock(home)
	if err != nil {
		t.Fatalf("ReadAppsLock: %v", err)
	}
	presets, _ := lock["presets"].(map[string]any)
	ent, ok := presets[ref].(map[string]any)
	return ent, ok
}

func dg3ReadRemovedPresets(t *testing.T, got any) []string {
	t.Helper()
	v := reflect.ValueOf(got)
	if !v.IsValid() || v.Kind() != reflect.Struct {
		t.Fatalf("UpdatePresets returned %T, want struct with RemovedPresets []string", got)
	}
	f := v.FieldByName("RemovedPresets")
	if !f.IsValid() {
		t.Fatalf("UpdatePresets result %T missing RemovedPresets field", got)
	}
	removed, ok := f.Interface().([]string)
	if !ok {
		t.Fatalf("UpdatePresets RemovedPresets has type %T, want []string", f.Interface())
	}
	return removed
}

func dg3HasHarnessCall(calls []dg1HarnessCall, method string) bool {
	for _, c := range calls {
		if c.Method == method {
			return true
		}
	}
	return false
}

func TestSetupRecordsDefaultGlobalInLock(t *testing.T) {
	home := t.TempDir()
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	dgBody := []byte(`{"version":4,"apps":{}}`)
	plainBody := []byte(`{"version":4,"apps":{}}`)
	idxBytes, err := json.Marshal(map[string]any{
		"schema":          1,
		"default_apps":    []any{},
		"default_presets": []any{"plain-seed"},
		"apps":            map[string]any{},
		"presets": map[string]any{
			"global-a": map[string]any{
				"version":        "1.0.0",
				"default_global": true,
				"url":            "presets/global-a.json",
				"sha256":         shaHex(dgBody),
			},
			"plain-seed": map[string]any{
				"version": "1.0.0",
				"url":     "presets/plain-seed.json",
				"sha256":  shaHex(plainBody),
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal index: %v", err)
	}
	urls := map[string][]byte{
		"https://cdn.example.test/index.json":              idxBytes,
		"https://cdn.example.test/presets/global-a.json":   dgBody,
		"https://cdn.example.test/presets/plain-seed.json": plainBody,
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

	if _, err := Setup(home, SetupOptions{Net: netCfg}); err != nil {
		t.Fatalf("Setup failed: %v", err)
	}

	dgEnt, ok := dg3LockPresetEntry(t, home, "official/global-a")
	if !ok {
		t.Fatalf("expected official/global-a in apps.lock.json")
	}
	if dg, _ := dgEnt["default_global"].(bool); !dg {
		t.Errorf("official/global-a default_global = %#v, want true", dgEnt["default_global"])
	}

	plainEnt, ok := dg3LockPresetEntry(t, home, "official/plain-seed")
	if !ok {
		t.Fatalf("expected official/plain-seed in apps.lock.json")
	}
	if dg, _ := plainEnt["default_global"].(bool); dg {
		t.Errorf("official/plain-seed default_global = %#v, want absent or false", plainEnt["default_global"])
	}
}

func TestUpdateRecordsDefaultGlobalInLock(t *testing.T) {
	home, stateDir, _, netCfg, urls, _, _, _, _ := setupUpdateTestEnv(t)
	addDefaultGlobalPresetToV2Catalog(t, urls, "global-new", "dg-new-skill")

	if _, err := Update(home, UpdateOptions{CurrentVersion: "3.0.0", StateDir: stateDir, Net: netCfg}); err != nil {
		t.Fatalf("Update failed: %v", err)
	}

	ent, ok := dg3LockPresetEntry(t, home, "official/global-new")
	if !ok {
		t.Fatalf("expected official/global-new in apps.lock.json")
	}
	if dg, _ := ent["default_global"].(bool); !dg {
		t.Errorf("official/global-new default_global = %#v, want true", ent["default_global"])
	}

	baseEnt, ok := dg3LockPresetEntry(t, home, "official/base")
	if !ok {
		t.Fatalf("expected official/base in apps.lock.json")
	}
	if dg, _ := baseEnt["default_global"].(bool); dg {
		t.Errorf("official/base default_global = %#v, want absent or false", baseEnt["default_global"])
	}
}

func TestUpdatePresetsBulkReturnsRemovedPresetsInsteadOfNotFound(t *testing.T) {
	home := t.TempDir()
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	keepBody := []byte(`{"version":4,"roles":{}}`)
	goneBody := []byte(`{"version":4,"roles":{}}`)
	idxV1, err := json.Marshal(map[string]any{
		"schema": 1,
		"apps":   map[string]any{},
		"presets": map[string]any{
			"keep": map[string]any{"version": "1.0.0", "url": "presets/keep.json", "sha256": shaHex(keepBody)},
			"gone": map[string]any{"version": "1.0.0", "url": "presets/gone.json", "sha256": shaHex(goneBody)},
		},
	})
	if err != nil {
		t.Fatalf("marshal v1 index: %v", err)
	}
	idxV2, err := json.Marshal(map[string]any{
		"schema": 1,
		"apps":   map[string]any{},
		"presets": map[string]any{
			"keep": map[string]any{"version": "1.0.1", "url": "presets/keep.json", "sha256": shaHex(keepBody)},
		},
	})
	if err != nil {
		t.Fatalf("marshal v2 index: %v", err)
	}
	urls := map[string][]byte{
		"https://cdn.example.test/index.json":        idxV1,
		"https://cdn.example.test/presets/keep.json": keepBody,
		"https://cdn.example.test/presets/gone.json": goneBody,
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

	if _, err := UpdatePresets(home, UpdatePresetsOptions{Ref: "official/keep", Net: netCfg}); err != nil {
		t.Fatalf("install official/keep: %v", err)
	}
	if _, err := UpdatePresets(home, UpdatePresetsOptions{Ref: "official/gone", Net: netCfg}); err != nil {
		t.Fatalf("install official/gone: %v", err)
	}

	urls["https://cdn.example.test/index.json"] = idxV2
	got, err := UpdatePresets(home, UpdatePresetsOptions{Net: netCfg})
	if err != nil {
		t.Fatalf("bulk UpdatePresets failed when catalog preset disappeared: %v", err)
	}
	removed := dg3ReadRemovedPresets(t, got)
	if !slices.Contains(removed, "official/gone") {
		t.Errorf("RemovedPresets = %v, want official/gone", removed)
	}
	if slices.Contains(removed, "official/keep") {
		t.Errorf("RemovedPresets unexpectedly contains official/keep: %v", removed)
	}
}

func setupDG3HarnessPresetEnv(t *testing.T, presetName string, defaultGlobalInCatalog bool, keepInCatalog bool) (home, stateDir, logPath string, netCfg MarketplaceNet) {
	t.Helper()
	tmp := t.TempDir()
	home = filepath.Join(tmp, "dg-home")
	stateDir = filepath.Join(tmp, "dg-state")
	logPath = filepath.Join(tmp, "harness-calls.jsonl")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })
	t.Setenv("DG_DG1_HARNESS_HELPER", "1")
	t.Setenv("DG_DG1_HARNESS_LOG", logPath)

	for _, d := range []string{home, stateDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	harnessEntry := installDG1HarnessApp(t, home, "dg1-harness", []string{"global"})
	harnessEntry["source"] = "local"
	presetBody := []byte(`{"version":4,"apps":{"dg1-harness":{"enabled":true}}}`)
	presetRel := filepath.Join("presets", "official", presetName+".json")
	presetAbs := filepath.Join(home, presetRel)
	if err := os.MkdirAll(filepath.Dir(presetAbs), 0o700); err != nil {
		t.Fatalf("mkdir preset dir: %v", err)
	}
	if err := os.WriteFile(presetAbs, presetBody, 0o444); err != nil {
		t.Fatalf("write preset file: %v", err)
	}

	lockDoc := map[string]any{
		"schema": 1,
		"apps": map[string]any{
			"dg1-harness": harnessEntry,
		},
		"presets": map[string]any{
			"official/" + presetName: map[string]any{
				"version":        "1.0.0",
				"source":         "official",
				"path":           filepath.ToSlash(presetRel),
				"sha256":         shaHex(presetBody),
				"installed_at":   "2026-01-01T00:00:00Z",
				"default_global": true,
			},
		},
	}
	rawLock, err := json.MarshalIndent(lockDoc, "", "  ")
	if err != nil {
		t.Fatalf("marshal lock: %v", err)
	}
	if err := os.WriteFile(filepath.Join(home, "apps.lock.json"), rawLock, 0o444); err != nil {
		t.Fatalf("write apps.lock.json: %v", err)
	}

	if _, _, err := SaveHomeConfig(home, map[string]any{
		"version": core.ConfigVersion,
		"presets": []any{map[string]any{"app": "official", "name": presetName}},
	}); err != nil {
		t.Fatalf("SaveHomeConfig: %v", err)
	}

	presetsIdx := map[string]any{}
	if keepInCatalog {
		presetsIdx[presetName] = map[string]any{
			"version":        "1.0.1",
			"url":            "presets/" + presetName + ".json",
			"sha256":         shaHex(presetBody),
			"default_global": defaultGlobalInCatalog,
		}
	}
	idxBytes, err := json.Marshal(map[string]any{
		"schema":  1,
		"apps":    map[string]any{},
		"presets": presetsIdx,
	})
	if err != nil {
		t.Fatalf("marshal index: %v", err)
	}
	urls := map[string][]byte{
		"https://cdn.example.test/index.json":                         idxBytes,
		"https://cdn.example.test/presets/" + presetName + ".json": presetBody,
	}
	netCfg = MarketplaceNet{
		OfficialIndexURL: "https://cdn.example.test/index.json",
		HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
			if b, ok := urls[rawURL]; ok {
				return b, nil
			}
			return nil, errors.New("404: " + rawURL)
		},
	}
	return home, stateDir, logPath, netCfg
}

func TestUpdateRemovesDeletedCatalogPresetAndReconciles(t *testing.T) {
	home, stateDir, logPath, netCfg := setupDG3HarnessPresetEnv(t, "gone-harness", false, false)

	if _, err := Update(home, UpdateOptions{CurrentVersion: "3.0.0", StateDir: stateDir, Net: netCfg}); err != nil {
		t.Fatalf("Update failed: %v", err)
	}

	if homeConfigHasPreset(t, home, "official", "gone-harness") {
		t.Errorf("expected deleted preset official/gone-harness to be removed from config.json")
	}
	if _, err := VerifyInstalledPreset(home, "official", "gone-harness", nil, nil); err == nil {
		t.Errorf("expected VerifyInstalledPreset(official/gone-harness) to fail after removal")
	}
	if _, ok := dg3LockPresetEntry(t, home, "official/gone-harness"); ok {
		t.Errorf("expected deleted preset official/gone-harness to be removed from apps.lock.json")
	}
	calls := readDG1HarnessCalls(t, logPath)
	if !dg3HasHarnessCall(calls, "harness.uninstall") {
		t.Errorf("expected ReconcileGlobalHarnesses to invoke harness.uninstall, got calls=%+v", calls)
	}
}

func TestUpdateDeactivatesOfficialPresetWhenDefaultGlobalBecomesFalse(t *testing.T) {
	home, stateDir, logPath, netCfg := setupDG3HarnessPresetEnv(t, "demoted", false, true)

	if _, err := Update(home, UpdateOptions{CurrentVersion: "3.0.0", StateDir: stateDir, Net: netCfg}); err != nil {
		t.Fatalf("Update failed: %v", err)
	}

	if homeConfigHasPreset(t, home, "official", "demoted") {
		t.Errorf("expected demoted official preset official/demoted to be removed from config.json")
	}
	calls := readDG1HarnessCalls(t, logPath)
	if !dg3HasHarnessCall(calls, "harness.uninstall") {
		t.Errorf("expected ReconcileGlobalHarnesses to invoke harness.uninstall, got calls=%+v", calls)
	}
}

func TestUpdateRespectsOwnerOptOutForLockedDefaultGlobalPreset(t *testing.T) {
	home, stateDir, _, netCfg, urls, _, _, _, _ := setupUpdateTestEnv(t)

	optOutBody := []byte(`{"version":4,"roles":{}}`)
	var idx map[string]any
	if err := json.Unmarshal(urls["https://cdn.example.test/index.json"], &idx); err != nil {
		t.Fatalf("unmarshal index: %v", err)
	}
	presetsMap := idx["presets"].(map[string]any)
	presetsMap["optout"] = map[string]any{
		"version":        "1.0.0",
		"url":            "presets/optout.json",
		"sha256":         shaHex(optOutBody),
		"default_global": true,
	}
	updatedIdx, err := json.Marshal(idx)
	if err != nil {
		t.Fatalf("marshal updated index: %v", err)
	}
	urls["https://cdn.example.test/index.json"] = updatedIdx
	urls["https://cdn.example.test/presets/optout.json"] = optOutBody

	if _, err := UpdatePresets(home, UpdatePresetsOptions{Ref: "official/optout", Net: netCfg}); err != nil {
		t.Fatalf("install official/optout: %v", err)
	}
	if _, err := UpdateAppsLock(home, func(d map[string]any) error {
		ent := d["presets"].(map[string]any)["official/optout"].(map[string]any)
		ent["default_global"] = true
		return nil
	}); err != nil {
		t.Fatalf("mark official/optout default_global in lock: %v", err)
	}

	// Owner removes official/optout from config.json while keeping it locked.
	if _, _, err := SaveHomeConfig(home, map[string]any{
		"version": core.ConfigVersion,
		"presets": []any{},
	}); err != nil {
		t.Fatalf("SaveHomeConfig: %v", err)
	}

	res, err := Update(home, UpdateOptions{CurrentVersion: "3.0.0", StateDir: stateDir, Net: netCfg})
	if err != nil {
		t.Fatalf("Update failed: %v", err)
	}

	if homeConfigHasPreset(t, home, "official", "optout") {
		t.Errorf("Update re-activated opted-out default_global preset official/optout in config.json")
	}
	if slices.Contains(res.ActivatedGlobalPresets, "official/optout") {
		t.Errorf("ActivatedGlobalPresets unexpectedly contains official/optout: %v", res.ActivatedGlobalPresets)
	}
}

func TestUpdateSkipsIncompatiblePresetUpdate(t *testing.T) {
	home, stateDir, _, netCfg, urls, _, _, _, _ := setupUpdateTestEnv(t)

	futureMD := []byte("# Future App\nNeeds engine 9.0.0.\n")
	futureMf, err := json.Marshal(map[string]any{
		"schema":             1,
		"api_version":        1,
		"name":               "future-req",
		"version":            "1.0.0",
		"min_engine_version": "9.0.0",
		"provides":           []any{"skill"},
		"scopes":             []any{"global", "project"},
		"files":              map[string]any{"SKILL.md": shaHex(futureMD)},
	})
	if err != nil {
		t.Fatalf("marshal future-req manifest: %v", err)
	}
	baseV2 := []byte(`{"version":4,"roles":{},"requires_apps":["future-req"],"tags":["v2"]}`)

	var idx map[string]any
	if err := json.Unmarshal(urls["https://cdn.example.test/index.json"], &idx); err != nil {
		t.Fatalf("unmarshal index: %v", err)
	}
	appsMap := idx["apps"].(map[string]any)
	appsMap["future-req"] = map[string]any{
		"version":            "1.0.0",
		"api_version":        1,
		"min_engine_version": "9.0.0",
		"manifest_url":       "https://cdn.example.test/apps/future-req/app.json",
		"manifest_sha256":    shaHex(futureMf),
	}
	presetsMap := idx["presets"].(map[string]any)
	presetsMap["base"] = map[string]any{
		"version":       "2.0.0",
		"url":           "presets/base.json",
		"sha256":        shaHex(baseV2),
		"requires_apps": []any{"future-req"},
	}
	updatedIdx, err := json.Marshal(idx)
	if err != nil {
		t.Fatalf("marshal updated index: %v", err)
	}
	urls["https://cdn.example.test/index.json"] = updatedIdx
	urls["https://cdn.example.test/apps/future-req/app.json"] = futureMf
	urls["https://cdn.example.test/apps/future-req/SKILL.md"] = futureMD
	urls["https://cdn.example.test/presets/base.json"] = baseV2

	preBaseEnt, ok := dg3LockPresetEntry(t, home, "official/base")
	if !ok {
		t.Fatalf("missing pre-update official/base lock entry")
	}
	basePath := filepath.Join(home, filepath.FromSlash(strVal(preBaseEnt["path"])))
	preBase, err := os.ReadFile(basePath)
	if err != nil {
		t.Fatalf("read pre-update base preset: %v", err)
	}

	res, err := Update(home, UpdateOptions{CurrentVersion: "3.0.0", StateDir: stateDir, Net: netCfg})
	if err != nil {
		t.Fatalf("Update failed: %v", err)
	}

	foundIncompat := false
	for _, inc := range res.SkippedIncompatible {
		if inc.Name == "future-req" && inc.MinEngineVersion == "9.0.0" {
			foundIncompat = true
			break
		}
	}
	if !foundIncompat {
		t.Errorf("SkippedIncompatible = %+v, want entry for future-req (min_engine_version=9.0.0)", res.SkippedIncompatible)
	}

	postBase, err := os.ReadFile(basePath)
	if err != nil {
		t.Fatalf("read post-update base preset: %v", err)
	}
	if string(postBase) != string(preBase) {
		t.Errorf("official/base was updated despite incompatible requires_apps:\ngot:  %s\nwant: %s", postBase, preBase)
	}
	ent, ok := dg3LockPresetEntry(t, home, "official/base")
	if !ok {
		t.Fatalf("expected official/base in apps.lock.json")
	}
	if ent["version"] != "1.0.0" {
		t.Errorf("official/base lock version = %v, want 1.0.0", ent["version"])
	}
}
