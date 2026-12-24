package runtime

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/hanzhad/delivery-gate/internal/core"
)

type presetInstallFixture struct {
	netCfg    MarketplaceNet
	sourceURL string
	urls      map[string][]byte
}

func makePresetInstallGuardManifest(t *testing.T, name, minEngineVersion string) []byte {
	t.Helper()
	m := map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        name,
		"version":     "1.0.0",
		"kind":        "guard",
		"provides":    []any{"guard"},
		"scopes":      []any{"global"},
		"guard":       map[string]any{"barriers": []any{"engine_perimeter"}},
	}
	if minEngineVersion != "" {
		m["min_engine_version"] = minEngineVersion
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal guard manifest %s: %v", name, err)
	}
	return b
}

func makePresetJSON(t *testing.T, presets []map[string]any, apps map[string]any) []byte {
	t.Helper()
	m := map[string]any{
		"version": core.ConfigVersion,
	}
	if len(presets) > 0 {
		m["presets"] = presets
	}
	if apps != nil {
		m["apps"] = apps
	}
	b, err := json.Marshal(m)
	if err != nil {
		t.Fatalf("marshal preset JSON: %v", err)
	}
	return b
}

func makeInstallPresetFixture(t *testing.T) presetInstallFixture {
	t.Helper()
	appAMF := makePresetInstallGuardManifest(t, "app-a", "")
	appBMF := makePresetInstallGuardManifest(t, "app-b", "")
	appFutureMF := makePresetInstallGuardManifest(t, "app-future", "99.0.0")
	orgGuardMF := makePresetInstallGuardManifest(t, "org-guard", "")

	childBody := makePresetJSON(t, nil, map[string]any{
		"app-b":      map[string]any{"enabled": true},
		"app-future": map[string]any{"enabled": true},
	})
	parentBody := makePresetJSON(t, []map[string]any{
		{"app": "official", "name": "child-preset"},
	}, map[string]any{
		"app-a": map[string]any{"enabled": true},
	})

	cycABody := makePresetJSON(t, []map[string]any{
		{"app": "official", "name": "cyc-b"},
	}, nil)
	cycBBody := makePresetJSON(t, []map[string]any{
		{"app": "official", "name": "cyc-a"},
	}, nil)

	d5Body := makePresetJSON(t, nil, nil)
	d4Body := makePresetJSON(t, []map[string]any{{"app": "official", "name": "d5"}}, nil)
	d3Body := makePresetJSON(t, []map[string]any{{"app": "official", "name": "d4"}}, nil)
	d2Body := makePresetJSON(t, []map[string]any{{"app": "official", "name": "d3"}}, nil)
	d1Body := makePresetJSON(t, []map[string]any{{"app": "official", "name": "d2"}}, nil)
	d0Body := makePresetJSON(t, []map[string]any{{"app": "official", "name": "d1"}}, nil)

	withLocalBody := makePresetJSON(t, []map[string]any{
		{"app": "local", "name": "personal-notes"},
	}, map[string]any{
		"app-a": map[string]any{"enabled": true},
	})

	teamBaseBody := makePresetJSON(t, []map[string]any{
		{"app": "official", "name": "child-preset"},
	}, map[string]any{
		"org-guard": map[string]any{"enabled": true},
	})

	offIdxBytes, _ := json.Marshal(map[string]any{
		"schema": 1,
		"apps": map[string]any{
			"app-a": map[string]any{
				"version":         "1.0.0",
				"manifest_url":    "apps/app-a/app.json",
				"manifest_sha256": shaHex(appAMF),
			},
			"app-b": map[string]any{
				"version":         "1.0.0",
				"manifest_url":    "apps/app-b/app.json",
				"manifest_sha256": shaHex(appBMF),
			},
			"app-future": map[string]any{
				"version":            "2.0.0",
				"min_engine_version": "99.0.0",
				"manifest_url":       "apps/app-future/app.json",
				"manifest_sha256":    shaHex(appFutureMF),
			},
		},
		"presets": map[string]any{
			"parent-preset": map[string]any{
				"version": "1.0.0",
				"url":     "presets/parent-preset.json",
				"sha256":  shaHex(parentBody),
			},
			"child-preset": map[string]any{
				"version": "1.0.0",
				"url":     "presets/child-preset.json",
				"sha256":  shaHex(childBody),
			},
			"cyc-a": map[string]any{
				"version": "1.0.0",
				"url":     "presets/cyc-a.json",
				"sha256":  shaHex(cycABody),
			},
			"cyc-b": map[string]any{
				"version": "1.0.0",
				"url":     "presets/cyc-b.json",
				"sha256":  shaHex(cycBBody),
			},
			"d0": map[string]any{"version": "1.0.0", "url": "presets/d0.json", "sha256": shaHex(d0Body)},
			"d1": map[string]any{"version": "1.0.0", "url": "presets/d1.json", "sha256": shaHex(d1Body)},
			"d2": map[string]any{"version": "1.0.0", "url": "presets/d2.json", "sha256": shaHex(d2Body)},
			"d3": map[string]any{"version": "1.0.0", "url": "presets/d3.json", "sha256": shaHex(d3Body)},
			"d4": map[string]any{"version": "1.0.0", "url": "presets/d4.json", "sha256": shaHex(d4Body)},
			"d5": map[string]any{"version": "1.0.0", "url": "presets/d5.json", "sha256": shaHex(d5Body)},
			"with-local": map[string]any{
				"version": "1.0.0",
				"url":     "presets/with-local.json",
				"sha256":  shaHex(withLocalBody),
			},
		},
	})

	srcIdxBytes, _ := json.Marshal(map[string]any{
		"schema": 1,
		"apps": map[string]any{
			"org-guard": map[string]any{
				"version":         "1.0.0",
				"manifest_url":    "apps/org-guard/app.json",
				"manifest_sha256": shaHex(orgGuardMF),
			},
		},
		"presets": map[string]any{
			"team-base": map[string]any{
				"version": "1.0.0",
				"url":     "presets/team-base.json",
				"sha256":  shaHex(teamBaseBody),
			},
		},
	})

	sourceURL := "https://org.example.test/my-org/index.json"
	urls := map[string][]byte{
		"https://cdn.example.test/index.json":                      offIdxBytes,
		"https://cdn.example.test/apps/app-a/app.json":             appAMF,
		"https://cdn.example.test/apps/app-b/app.json":             appBMF,
		"https://cdn.example.test/apps/app-future/app.json":        appFutureMF,
		"https://cdn.example.test/presets/parent-preset.json":      parentBody,
		"https://cdn.example.test/presets/child-preset.json":       childBody,
		"https://cdn.example.test/presets/cyc-a.json":              cycABody,
		"https://cdn.example.test/presets/cyc-b.json":              cycBBody,
		"https://cdn.example.test/presets/d0.json":                 d0Body,
		"https://cdn.example.test/presets/d1.json":                 d1Body,
		"https://cdn.example.test/presets/d2.json":                 d2Body,
		"https://cdn.example.test/presets/d3.json":                 d3Body,
		"https://cdn.example.test/presets/d4.json":                 d4Body,
		"https://cdn.example.test/presets/d5.json":                 d5Body,
		"https://cdn.example.test/presets/with-local.json":         withLocalBody,
		sourceURL:                                                  srcIdxBytes,
		"https://org.example.test/my-org/apps/org-guard/app.json":  orgGuardMF,
		"https://org.example.test/my-org/presets/team-base.json":   teamBaseBody,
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
	return presetInstallFixture{netCfg: netCfg, sourceURL: sourceURL, urls: urls}
}

func presetRefsFromInfos(infos []InstalledPresetInfo) []string {
	out := make([]string, 0, len(infos))
	for _, info := range infos {
		out = append(out, info.Ref)
	}
	return out
}

func TestInstallPresetOfficialWithNestedPresetsAndMissingApps(t *testing.T) {
	fx := makeInstallPresetFixture(t)
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}

	res, err := InstallPreset(home, "official/parent-preset", InstallPresetOptions{
		CurrentVersion: "1.0.0",
		Net:            fx.netCfg,
	})
	if err != nil {
		t.Fatalf("InstallPreset failed: %v", err)
	}
	if res.Preset.Ref != "official/parent-preset" {
		t.Errorf("res.Preset.Ref = %q, want %q", res.Preset.Ref, "official/parent-preset")
	}

	installedRefs := presetRefsFromInfos(res.InstalledPresets)
	for _, want := range []string{"official/parent-preset", "official/child-preset"} {
		if !slices.Contains(installedRefs, want) {
			t.Errorf("res.InstalledPresets = %v, want to contain %q", installedRefs, want)
		}
	}

	listed, err := ListPresets(home)
	if err != nil {
		t.Fatalf("ListPresets: %v", err)
	}
	listedRefs := presetRefsFromInfos(listed)
	for _, want := range []string{"official/parent-preset", "official/child-preset"} {
		if !slices.Contains(listedRefs, want) {
			t.Errorf("ListPresets = %v, want to contain %q", listedRefs, want)
		}
	}

	for _, wantApp := range []string{"app-a", "app-b"} {
		if !slices.Contains(res.InstalledApps, wantApp) {
			t.Errorf("res.InstalledApps = %v, want to contain %q", res.InstalledApps, wantApp)
		}
	}
	if slices.Contains(res.InstalledApps, "app-future") {
		t.Errorf("res.InstalledApps must not contain incompatible app-future: %v", res.InstalledApps)
	}

	foundIncompat := false
	for _, inc := range res.SkippedIncompatible {
		if inc.Name == "app-future" {
			foundIncompat = true
			if inc.MinEngineVersion != "99.0.0" {
				t.Errorf("SkippedIncompatible[app-future].MinEngineVersion = %q, want 99.0.0", inc.MinEngineVersion)
			}
			if inc.Reason == "" {
				t.Errorf("SkippedIncompatible[app-future].Reason must be non-empty")
			}
		}
	}
	if !foundIncompat {
		t.Errorf("res.SkippedIncompatible = %+v, want app-future", res.SkippedIncompatible)
	}

	lock, err := ReadAppsLock(home)
	if err != nil {
		t.Fatalf("ReadAppsLock: %v", err)
	}
	lockedApps, _ := lock["apps"].(map[string]any)
	for _, wantApp := range []string{"app-a", "app-b"} {
		if _, ok := lockedApps[wantApp]; !ok {
			t.Errorf("apps.lock.json missing %q (got %v)", wantApp, lockedApps)
		}
	}
	if _, ok := lockedApps["app-future"]; ok {
		t.Errorf("apps.lock.json must not contain incompatible app-future")
	}
}

func TestInstallPresetFromConnectedSource(t *testing.T) {
	fx := makeInstallPresetFixture(t)
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := AddSource(home, fx.sourceURL, "my-org", ""); err != nil {
		t.Fatalf("AddSource: %v", err)
	}

	res, err := InstallPreset(home, "team-base", InstallPresetOptions{
		SourceName:     "my-org",
		CurrentVersion: "1.0.0",
		Net:            fx.netCfg,
	})
	if err != nil {
		t.Fatalf("InstallPreset from source failed: %v", err)
	}
	if res.Preset.Ref != "my-org/team-base" {
		t.Errorf("res.Preset.Ref = %q, want %q", res.Preset.Ref, "my-org/team-base")
	}
	installedRefs := presetRefsFromInfos(res.InstalledPresets)
	for _, want := range []string{"my-org/team-base", "official/child-preset"} {
		if !slices.Contains(installedRefs, want) {
			t.Errorf("res.InstalledPresets = %v, want to contain %q", installedRefs, want)
		}
	}
	if !slices.Contains(res.InstalledApps, "org-guard") {
		t.Errorf("res.InstalledApps = %v, want to contain org-guard", res.InstalledApps)
	}
}

func TestInstallPresetCycleSafeAndMaxDepth(t *testing.T) {
	t.Run("cycle_safe", func(t *testing.T) {
		fx := makeInstallPresetFixture(t)
		home := filepath.Join(t.TempDir(), "dg-home")
		t.Cleanup(func() { _ = ClearReadonlyTree(home) })
		if err := os.MkdirAll(home, 0o700); err != nil {
			t.Fatal(err)
		}

		res, err := InstallPreset(home, "official/cyc-a", InstallPresetOptions{
			CurrentVersion: "1.0.0",
			Net:            fx.netCfg,
		})
		if err != nil {
			t.Fatalf("InstallPreset cycle failed: %v", err)
		}
		installedRefs := presetRefsFromInfos(res.InstalledPresets)
		for _, want := range []string{"official/cyc-a", "official/cyc-b"} {
			if !slices.Contains(installedRefs, want) {
				t.Errorf("res.InstalledPresets = %v, want to contain %q", installedRefs, want)
			}
		}
	})

	t.Run("max_depth", func(t *testing.T) {
		fx := makeInstallPresetFixture(t)
		home := filepath.Join(t.TempDir(), "dg-home")
		t.Cleanup(func() { _ = ClearReadonlyTree(home) })
		if err := os.MkdirAll(home, 0o700); err != nil {
			t.Fatal(err)
		}

		_, err := InstallPreset(home, "official/d0", InstallPresetOptions{
			CurrentVersion: "1.0.0",
			Net:            fx.netCfg,
		})
		if err == nil {
			listed, listErr := ListPresets(home)
			if listErr != nil {
				t.Fatalf("ListPresets: %v", listErr)
			}
			listedRefs := presetRefsFromInfos(listed)
			if slices.Contains(listedRefs, "official/d5") {
				t.Fatalf("InstallPreset exceeded core.MaxPresetDepth (%d) and installed official/d5: %v", core.MaxPresetDepth, listedRefs)
			}
		}
	})
}

func TestInstallPresetSkipsLocalNestedPresetAndMissingErrors(t *testing.T) {
	fx := makeInstallPresetFixture(t)
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}

	res, err := InstallPreset(home, "official/with-local", InstallPresetOptions{
		CurrentVersion: "1.0.0",
		Net:            fx.netCfg,
	})
	if err != nil {
		t.Fatalf("InstallPreset with local nested preset failed: %v", err)
	}
	if res.Preset.Ref != "official/with-local" {
		t.Errorf("res.Preset.Ref = %q, want %q", res.Preset.Ref, "official/with-local")
	}
	if !slices.Contains(res.InstalledApps, "app-a") {
		t.Errorf("res.InstalledApps = %v, want app-a", res.InstalledApps)
	}

	if _, err := InstallPreset(home, "official/does-not-exist", InstallPresetOptions{
		CurrentVersion: "1.0.0",
		Net:            fx.netCfg,
	}); err == nil {
		t.Fatalf("expected error for missing preset official/does-not-exist, got nil")
	}
}

func TestInstallPresetSkipsAlreadyInstalledApp(t *testing.T) {
	fx := makeInstallPresetFixture(t)
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}

	if _, err := InstallApp(home, "app-a", InstallAppOptions{Net: fx.netCfg}); err != nil {
		t.Fatalf("pre-install app-a: %v", err)
	}

	res, err := InstallPreset(home, "official/parent-preset", InstallPresetOptions{
		CurrentVersion: "1.0.0",
		Net:            fx.netCfg,
	})
	if err != nil {
		t.Fatalf("InstallPreset failed: %v", err)
	}
	if slices.Contains(res.InstalledApps, "app-a") {
		t.Errorf("expected already-installed app-a not to be reinstalled, got InstalledApps=%v", res.InstalledApps)
	}
	if !slices.Contains(res.InstalledApps, "app-b") {
		t.Errorf("expected missing app-b in InstalledApps, got %v", res.InstalledApps)
	}
}
