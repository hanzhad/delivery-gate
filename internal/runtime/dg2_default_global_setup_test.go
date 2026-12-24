package runtime

import (
	"bytes"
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

type dg2Fixture struct {
	netCfg    MarketplaceNet
	sourceURL string
	urls      map[string][]byte
}

func makeDG2GuardManifest(t *testing.T, name string) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        name,
		"version":     "1.0.0",
		"kind":        "guard",
		"provides":    []any{"guard"},
		"scopes":      []any{"global"},
		"guard":       map[string]any{"barriers": []any{"engine_perimeter"}},
	})
	if err != nil {
		t.Fatalf("marshal guard manifest %s: %v", name, err)
	}
	return b
}

func makeDG2Fixture(t *testing.T) dg2Fixture {
	t.Helper()
	alphaMF := makeDG2GuardManifest(t, "alpha-guard")
	betaMF := makeDG2GuardManifest(t, "beta-guard")
	gammaMF := makeDG2GuardManifest(t, "gamma-guard")
	nestedMF := makeDG2GuardManifest(t, "nested-disabled-guard")

	aGlobalBody, _ := json.Marshal(map[string]any{
		"version": core.ConfigVersion,
		"apps": map[string]any{
			"alpha-guard": map[string]any{"enabled": true},
			"beta-guard":  map[string]any{"enabled": false},
			"gamma-guard": map[string]any{"enabled": false},
		},
	})
	nestedSubBody, _ := json.Marshal(map[string]any{
		"version": core.ConfigVersion,
		"apps": map[string]any{
			"nested-disabled-guard": map[string]any{"enabled": false},
		},
	})
	zGlobalBody, _ := json.Marshal(map[string]any{
		"version": core.ConfigVersion,
		"presets": []any{
			map[string]any{"app": "official", "name": "nested-sub"},
		},
	})
	emptyPresetBody, _ := json.Marshal(map[string]any{
		"version": core.ConfigVersion,
		"apps":    map[string]any{},
	})
	pGlobalBody, _ := json.Marshal(map[string]any{
		"version": core.ConfigVersion,
		"apps": map[string]any{
			"beta-guard": map[string]any{"enabled": true},
		},
	})

	offIdxBytes, _ := json.Marshal(map[string]any{
		"schema":          1,
		"default_apps":    []any{},
		"default_presets": []any{"nested-sub"},
		"apps": map[string]any{
			"alpha-guard": map[string]any{
				"version":         "1.0.0",
				"manifest_url":    "apps/alpha-guard/app.json",
				"manifest_sha256": shaHex(alphaMF),
			},
			"beta-guard": map[string]any{
				"version":         "1.0.0",
				"manifest_url":    "apps/beta-guard/app.json",
				"manifest_sha256": shaHex(betaMF),
			},
			"gamma-guard": map[string]any{
				"version":         "1.0.0",
				"manifest_url":    "apps/gamma-guard/app.json",
				"manifest_sha256": shaHex(gammaMF),
			},
			"nested-disabled-guard": map[string]any{
				"version":         "1.0.0",
				"manifest_url":    "apps/nested-disabled-guard/app.json",
				"manifest_sha256": shaHex(nestedMF),
			},
		},
		"presets": map[string]any{
			"z-global": map[string]any{
				"version":        "1.0.0",
				"default_global": true,
				"url":            "presets/z-global.json",
				"sha256":         shaHex(zGlobalBody),
			},
			"a-global": map[string]any{
				"version":        "1.0.0",
				"default_global": true,
				"url":            "presets/a-global.json",
				"sha256":         shaHex(aGlobalBody),
			},
			"nested-sub": map[string]any{
				"version": "1.0.0",
				"url":     "presets/nested-sub.json",
				"sha256":  shaHex(nestedSubBody),
			},
			"opt-preset": map[string]any{
				"version":        "1.0.0",
				"default_global": false,
				"url":            "presets/opt-preset.json",
				"sha256":         shaHex(emptyPresetBody),
			},
			"str-true": map[string]any{
				"version":        "1.0.0",
				"default_global": "true",
				"url":            "presets/str-true.json",
				"sha256":         shaHex(emptyPresetBody),
			},
			"num-one": map[string]any{
				"version":        "1.0.0",
				"default_global": 1,
				"url":            "presets/num-one.json",
				"sha256":         shaHex(emptyPresetBody),
			},
			"obj-true": map[string]any{
				"version":        "1.0.0",
				"default_global": map[string]any{"enabled": true},
				"url":            "presets/obj-true.json",
				"sha256":         shaHex(emptyPresetBody),
			},
		},
	})

	srcIdxBytes, _ := json.Marshal(map[string]any{
		"schema": 1,
		"apps":   map[string]any{},
		"presets": map[string]any{
			"p-global": map[string]any{
				"version":        "1.0.0",
				"default_global": true,
				"url":            "presets/p-global.json",
				"sha256":         shaHex(pGlobalBody),
			},
			"p-opt": map[string]any{
				"version":        "1.0.0",
				"default_global": false,
				"url":            "presets/p-opt.json",
				"sha256":         shaHex(emptyPresetBody),
			},
			"p-str": map[string]any{
				"version":        "1.0.0",
				"default_global": "true",
				"url":            "presets/p-str.json",
				"sha256":         shaHex(emptyPresetBody),
			},
		},
	})

	sourceURL := "https://personal.example.test/my-presets/index.json"
	urls := map[string][]byte{
		"https://cdn.example.test/index.json":                          offIdxBytes,
		"https://cdn.example.test/apps/alpha-guard/app.json":           alphaMF,
		"https://cdn.example.test/apps/beta-guard/app.json":            betaMF,
		"https://cdn.example.test/apps/gamma-guard/app.json":           gammaMF,
		"https://cdn.example.test/apps/nested-disabled-guard/app.json": nestedMF,
		"https://cdn.example.test/presets/a-global.json":               aGlobalBody,
		"https://cdn.example.test/presets/z-global.json":               zGlobalBody,
		"https://cdn.example.test/presets/nested-sub.json":             nestedSubBody,
		"https://cdn.example.test/presets/opt-preset.json":             emptyPresetBody,
		"https://cdn.example.test/presets/str-true.json":               emptyPresetBody,
		"https://cdn.example.test/presets/num-one.json":                emptyPresetBody,
		"https://cdn.example.test/presets/obj-true.json":               emptyPresetBody,
		sourceURL: srcIdxBytes,
		"https://personal.example.test/my-presets/presets/p-global.json": pGlobalBody,
		"https://personal.example.test/my-presets/presets/p-opt.json":    emptyPresetBody,
		"https://personal.example.test/my-presets/presets/p-str.json":    emptyPresetBody,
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
	return dg2Fixture{netCfg: netCfg, sourceURL: sourceURL, urls: urls}
}

func readHomePresetRefs(t *testing.T, home string) []string {
	t.Helper()
	raw, err := loadHomeConfigRaw(home)
	if err != nil {
		t.Fatalf("loadHomeConfigRaw: %v", err)
	}
	items, _ := raw["presets"].([]any)
	refs := make([]string, 0, len(items))
	for _, it := range items {
		m, ok := it.(map[string]any)
		if !ok {
			t.Fatalf("preset entry is not object: %#v", it)
		}
		refs = append(refs, strVal(m["app"])+"/"+strVal(m["name"]))
	}
	return refs
}

func readSetupActivatedGlobalPresets(t *testing.T, res SetupResult) []string {
	t.Helper()
	v := reflect.ValueOf(res).FieldByName("ActivatedGlobalPresets")
	if !v.IsValid() {
		t.Fatalf("SetupResult missing ActivatedGlobalPresets field")
	}
	got, ok := v.Interface().([]string)
	if !ok {
		t.Fatalf("SetupResult.ActivatedGlobalPresets has type %T, want []string", v.Interface())
	}
	return got
}

func findResolvedApp(t *testing.T, cfg core.ProjectConfig, id string) core.AppBinding {
	t.Helper()
	for _, b := range cfg.Apps {
		if b.ID == id || b.App == id {
			return b
		}
	}
	t.Fatalf("resolved config missing app binding %q (apps=%#v)", id, cfg.Apps)
	return core.AppBinding{}
}

func TestDG2SetupDiscoversDefaultGlobalOrderingAndIgnoresNonBool(t *testing.T) {
	fx := makeDG2Fixture(t)
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	res, err := Setup(home, SetupOptions{SourceURL: fx.sourceURL, Net: fx.netCfg})
	if err != nil || !res.OK {
		t.Fatalf("Setup = (%#v, %v)", res, err)
	}

	wantPresets := []string{"official/a-global", "official/z-global", "my-presets/p-global"}
	gotActivated := readSetupActivatedGlobalPresets(t, res)
	if !slices.Equal(gotActivated, wantPresets) {
		t.Fatalf("SetupResult.ActivatedGlobalPresets = %v, want %v", gotActivated, wantPresets)
	}

	gotConfigPresets := readHomePresetRefs(t, home)
	if !slices.Equal(gotConfigPresets, wantPresets) {
		t.Fatalf("home config presets = %v, want %v", gotConfigPresets, wantPresets)
	}

	lock, err := ReadAppsLock(home)
	if err != nil {
		t.Fatalf("ReadAppsLock: %v", err)
	}
	lockedApps, _ := lock["apps"].(map[string]any)
	for _, wantApp := range []string{"alpha-guard", "beta-guard", "gamma-guard", "nested-disabled-guard"} {
		if _, ok := lockedApps[wantApp]; !ok {
			t.Errorf("apps.lock.json missing preset-referenced app %q (installed: %v)", wantApp, lockedApps)
		}
	}

	_, resolvedCfg, err := ResolveGlobalConfig(home, lock)
	if err != nil {
		t.Fatalf("ResolveGlobalConfig: %v", err)
	}
	if !findResolvedApp(t, resolvedCfg, "alpha-guard").Enabled {
		t.Errorf("alpha-guard enabled = false, want true")
	}
	if !findResolvedApp(t, resolvedCfg, "beta-guard").Enabled {
		t.Errorf("beta-guard enabled = false, want true (source default_global preset must override official)")
	}
	if findResolvedApp(t, resolvedCfg, "gamma-guard").Enabled {
		t.Errorf("gamma-guard enabled = true, want false")
	}
	if findResolvedApp(t, resolvedCfg, "nested-disabled-guard").Enabled {
		t.Errorf("nested-disabled-guard enabled = true, want false")
	}
}

func TestDG2SetupIdempotentAndPreservesOwnerOverridesAndSetsVersion(t *testing.T) {
	fx := makeDG2Fixture(t)
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	preCfg := []byte(`{"apps":{"alpha-guard":{"enabled":false}}}`)
	if err := os.WriteFile(filepath.Join(home, "config.json"), preCfg, 0o600); err != nil {
		t.Fatalf("write initial config.json: %v", err)
	}

	res1, err := Setup(home, SetupOptions{SourceURL: fx.sourceURL, Net: fx.netCfg})
	if err != nil || !res1.OK {
		t.Fatalf("initial Setup = (%#v, %v)", res1, err)
	}

	raw1, err := loadHomeConfigRaw(home)
	if err != nil {
		t.Fatalf("loadHomeConfigRaw after initial Setup: %v", err)
	}
	if v, ok := asIntStrict(raw1["version"]); !ok || v != core.ConfigVersion {
		t.Fatalf("home config version = %#v, want %d", raw1["version"], core.ConfigVersion)
	}
	wantPresets := []string{"official/a-global", "official/z-global", "my-presets/p-global"}
	if got := readHomePresetRefs(t, home); !slices.Equal(got, wantPresets) {
		t.Fatalf("initial home config presets = %v, want %v", got, wantPresets)
	}

	_, resolved1, err := ResolveGlobalConfig(home, nil)
	if err != nil {
		t.Fatalf("ResolveGlobalConfig after initial Setup: %v", err)
	}
	if findResolvedApp(t, resolved1, "alpha-guard").Enabled {
		t.Fatalf("owner disable for alpha-guard was overwritten; enabled = true, want false")
	}

	res2, err := Setup(home, SetupOptions{SourceURL: fx.sourceURL, Net: fx.netCfg})
	if err != nil || !res2.OK {
		t.Fatalf("re-run Setup = (%#v, %v)", res2, err)
	}
	if got := readHomePresetRefs(t, home); !slices.Equal(got, wantPresets) {
		t.Fatalf("re-run home config presets = %v, want %v (must not duplicate)", got, wantPresets)
	}
	_, resolved2, err := ResolveGlobalConfig(home, nil)
	if err != nil {
		t.Fatalf("ResolveGlobalConfig after re-run Setup: %v", err)
	}
	if findResolvedApp(t, resolved2, "alpha-guard").Enabled {
		t.Fatalf("owner disable for alpha-guard was overwritten on re-run; enabled = true, want false")
	}
}

func TestDG2SetupBlockedInfraNeverActivatesUninstalledPreset(t *testing.T) {
	t.Run("official_preset_fetch_failure", func(t *testing.T) {
		fx := makeDG2Fixture(t)
		delete(fx.urls, "https://cdn.example.test/presets/a-global.json")

		home := filepath.Join(t.TempDir(), "dg-home")
		t.Cleanup(func() { _ = ClearReadonlyTree(home) })

		_, err := Setup(home, SetupOptions{Net: fx.netCfg})
		assertMktErr(t, err, "BLOCKED_INFRA")

		if got := readHomePresetRefs(t, home); slices.Contains(got, "official/a-global") {
			t.Fatalf("failed official preset was activated in home config: %v", got)
		}
	})

	t.Run("source_preset_fetch_failure", func(t *testing.T) {
		fx := makeDG2Fixture(t)
		delete(fx.urls, "https://personal.example.test/my-presets/presets/p-global.json")

		home := filepath.Join(t.TempDir(), "dg-home")
		t.Cleanup(func() { _ = ClearReadonlyTree(home) })

		_, err := Setup(home, SetupOptions{SourceURL: fx.sourceURL, Net: fx.netCfg})
		assertMktErr(t, err, "BLOCKED_INFRA")

		if got := readHomePresetRefs(t, home); slices.Contains(got, "my-presets/p-global") {
			t.Fatalf("failed source preset was activated in home config: %v", got)
		}
	})
}

func TestDG2RunSetupCLIEmitsActivatedGlobalPresetsJSON(t *testing.T) {
	fx := makeDG2Fixture(t)
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })
	env := map[string]string{"DELIVERY_GATE_HOME": home}

	var out, errBuf bytes.Buffer
	code := RunSetupCLI([]string{"--source", fx.sourceURL, "--json"}, &out, &errBuf, SysCLIOptions{
		Env: env,
		Net: fx.netCfg,
	})
	if code != 0 {
		t.Fatalf("RunSetupCLI exit code = %d, out=%q, err=%q", code, out.String(), errBuf.String())
	}

	var payload map[string]any
	if err := json.Unmarshal(out.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal RunSetupCLI JSON: %v (raw=%q)", err, out.String())
	}
	if payload["ok"] != true {
		t.Fatalf("payload.ok = %#v, want true", payload["ok"])
	}
	if _, hasApps := payload["apps"]; !hasApps {
		t.Errorf("payload missing backward-compatible key \"apps\": %#v", payload)
	}
	if _, hasPresets := payload["presets"]; !hasPresets {
		t.Errorf("payload missing backward-compatible key \"presets\": %#v", payload)
	}

	rawActivated, ok := payload["activated_global_presets"].([]any)
	if !ok {
		t.Fatalf("payload.activated_global_presets = %#v, want JSON array", payload["activated_global_presets"])
	}
	got := make([]string, 0, len(rawActivated))
	for _, item := range rawActivated {
		got = append(got, strVal(item))
	}
	want := []string{"official/a-global", "official/z-global", "my-presets/p-global"}
	if !slices.Equal(got, want) {
		t.Fatalf("payload.activated_global_presets = %v, want %v", got, want)
	}
}

func makeDG2DisabledPresetFixture(t *testing.T, includeStrict bool) dg2Fixture {
	t.Helper()
	basicMF := makeDG2GuardManifest(t, "basic-guard")
	strictMF := makeDG2GuardManifest(t, "strict-guard")

	basicBody, err := json.Marshal(map[string]any{
		"version": core.ConfigVersion,
		"apps": map[string]any{
			"basic-guard": map[string]any{"enabled": true},
		},
	})
	if err != nil {
		t.Fatalf("marshal basic preset: %v", err)
	}
	strictBody, err := json.Marshal(map[string]any{
		"version": core.ConfigVersion,
		"apps": map[string]any{
			"strict-guard": map[string]any{"enabled": true},
		},
	})
	if err != nil {
		t.Fatalf("marshal strict preset: %v", err)
	}

	apps := map[string]any{
		"basic-guard": map[string]any{
			"version":         "1.0.0",
			"manifest_url":    "apps/basic-guard/app.json",
			"manifest_sha256": shaHex(basicMF),
		},
	}
	presets := map[string]any{
		"basic": map[string]any{
			"version":        "1.0.0",
			"default_global": true,
			"url":            "presets/basic.json",
			"sha256":         shaHex(basicBody),
		},
	}
	urls := map[string][]byte{
		"https://cdn.example.test/apps/basic-guard/app.json": basicMF,
		"https://cdn.example.test/presets/basic.json":        basicBody,
	}
	if includeStrict {
		apps["strict-guard"] = map[string]any{
			"version":         "1.0.0",
			"manifest_url":    "apps/strict-guard/app.json",
			"manifest_sha256": shaHex(strictMF),
		}
		presets["strict"] = map[string]any{
			"version":                 "1.0.0",
			"default_global_disabled": true,
			"url":                     "presets/strict.json",
			"sha256":                  shaHex(strictBody),
		}
		urls["https://cdn.example.test/apps/strict-guard/app.json"] = strictMF
		urls["https://cdn.example.test/presets/strict.json"] = strictBody
	}

	idxBytes, err := json.Marshal(map[string]any{
		"schema":       1,
		"default_apps": []any{},
		"apps":         apps,
		"presets":      presets,
	})
	if err != nil {
		t.Fatalf("marshal index: %v", err)
	}
	urls["https://cdn.example.test/index.json"] = idxBytes

	netCfg := MarketplaceNet{
		OfficialIndexURL: "https://cdn.example.test/index.json",
		HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
			if b, ok := urls[rawURL]; ok {
				return b, nil
			}
			return nil, errors.New("404: " + rawURL)
		},
	}
	return dg2Fixture{netCfg: netCfg, urls: urls}
}

func findHomePresetEntries(t *testing.T, home, app, name string) []map[string]any {
	t.Helper()
	raw, err := loadHomeConfigRaw(home)
	if err != nil {
		t.Fatalf("loadHomeConfigRaw: %v", err)
	}
	items, _ := raw["presets"].([]any)
	var out []map[string]any
	for _, it := range items {
		m, ok := it.(map[string]any)
		if !ok {
			t.Fatalf("preset entry is not object: %#v", it)
		}
		if strVal(m["app"]) == app && strVal(m["name"]) == name {
			out = append(out, m)
		}
	}
	return out
}

func assertResolvedAppInactive(t *testing.T, cfg core.ProjectConfig, id string) {
	t.Helper()
	for _, b := range cfg.Apps {
		if (b.ID == id || b.App == id) && b.Enabled {
			t.Fatalf("app %q enabled = true, want inactive (absent or disabled)", id)
		}
	}
}

func assertPresetInstalled(t *testing.T, home, ref string) {
	t.Helper()
	presets, err := ListPresets(home)
	if err != nil {
		t.Fatalf("ListPresets: %v", err)
	}
	for _, p := range presets {
		if p.Ref == ref {
			return
		}
	}
	t.Fatalf("preset %q not installed (got %+v)", ref, presets)
}

func TestDG2SetupPreloadsDefaultGlobalDisabledPreset(t *testing.T) {
	fx := makeDG2DisabledPresetFixture(t, true)
	home := filepath.Join(t.TempDir(), "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	res, err := Setup(home, SetupOptions{Net: fx.netCfg})
	if err != nil || !res.OK {
		t.Fatalf("Setup = (%#v, %v)", res, err)
	}
	if !slices.Contains(res.ActivatedGlobalPresets, "official/basic") {
		t.Fatalf("SetupResult.ActivatedGlobalPresets = %v, want to contain %q", res.ActivatedGlobalPresets, "official/basic")
	}
	if slices.Contains(res.ActivatedGlobalPresets, "official/strict") {
		t.Fatalf("SetupResult.ActivatedGlobalPresets = %v, must not contain disabled preset %q", res.ActivatedGlobalPresets, "official/strict")
	}

	assertPresetInstalled(t, home, "official/basic")
	assertPresetInstalled(t, home, "official/strict")

	lock, err := ReadAppsLock(home)
	if err != nil {
		t.Fatalf("ReadAppsLock: %v", err)
	}
	lockedApps, _ := lock["apps"].(map[string]any)
	for _, wantApp := range []string{"basic-guard", "strict-guard"} {
		if _, ok := lockedApps[wantApp]; !ok {
			t.Errorf("apps.lock.json missing app %q (installed: %v)", wantApp, lockedApps)
		}
	}

	basicEntries := findHomePresetEntries(t, home, "official", "basic")
	if len(basicEntries) != 1 {
		t.Fatalf("home config official/basic entries = %d, want 1 (%#v)", len(basicEntries), basicEntries)
	}
	if en, exists := basicEntries[0]["enabled"]; exists && en != true {
		t.Fatalf("official/basic enabled = %#v, want absent or true", en)
	}

	strictEntries := findHomePresetEntries(t, home, "official", "strict")
	if len(strictEntries) != 1 {
		t.Fatalf("home config official/strict entries = %d, want 1 (%#v)", len(strictEntries), strictEntries)
	}
	if en, exists := strictEntries[0]["enabled"]; !exists || en != false {
		t.Fatalf("official/strict enabled = %#v (exists=%v), want false", en, exists)
	}

	_, resolvedCfg, err := ResolveGlobalConfig(home, lock)
	if err != nil {
		t.Fatalf("ResolveGlobalConfig: %v", err)
	}
	if !findResolvedApp(t, resolvedCfg, "basic-guard").Enabled {
		t.Errorf("basic-guard enabled = false, want true")
	}
	assertResolvedAppInactive(t, resolvedCfg, "strict-guard")
}

func TestDG2SetupPreservesUserEnabledDefaultGlobalDisabledPreset(t *testing.T) {
	cases := []struct {
		name     string
		preEntry string
		wantKey  bool
	}{
		{
			name:     "explicit_enabled_true",
			preEntry: `{"app":"official","name":"strict","enabled":true}`,
			wantKey:  true,
		},
		{
			name:     "omitted_enabled",
			preEntry: `{"app":"official","name":"strict"}`,
			wantKey:  false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := makeDG2DisabledPresetFixture(t, true)
			home := filepath.Join(t.TempDir(), "dg-home")
			t.Cleanup(func() { _ = ClearReadonlyTree(home) })

			if err := os.MkdirAll(home, 0o700); err != nil {
				t.Fatalf("mkdir home: %v", err)
			}
			preCfg := []byte(`{"presets":[` + tc.preEntry + `]}`)
			if err := os.WriteFile(filepath.Join(home, "config.json"), preCfg, 0o600); err != nil {
				t.Fatalf("write config.json: %v", err)
			}

			res, err := Setup(home, SetupOptions{Net: fx.netCfg})
			if err != nil || !res.OK {
				t.Fatalf("Setup = (%#v, %v)", res, err)
			}

			strictEntries := findHomePresetEntries(t, home, "official", "strict")
			if len(strictEntries) != 1 {
				t.Fatalf("official/strict entries = %d, want 1 (%#v)", len(strictEntries), strictEntries)
			}
			en, exists := strictEntries[0]["enabled"]
			if tc.wantKey && (!exists || en != true) {
				t.Fatalf("official/strict enabled = %#v (exists=%v), want true", en, exists)
			}
			if !tc.wantKey && exists {
				t.Fatalf("official/strict enabled = %#v, want omitted", en)
			}

			lock, err := ReadAppsLock(home)
			if err != nil {
				t.Fatalf("ReadAppsLock: %v", err)
			}
			_, resolvedCfg, err := ResolveGlobalConfig(home, lock)
			if err != nil {
				t.Fatalf("ResolveGlobalConfig: %v", err)
			}
			if !findResolvedApp(t, resolvedCfg, "strict-guard").Enabled {
				t.Fatalf("strict-guard enabled = false, want true")
			}
		})
	}
}

func TestDG2UpdatePreloadsNewDefaultGlobalDisabledPreset(t *testing.T) {
	initial := makeDG2DisabledPresetFixture(t, false)
	home := filepath.Join(t.TempDir(), "dg-home")
	stateDir := filepath.Join(t.TempDir(), "dg-state")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	if res, err := Setup(home, SetupOptions{Net: initial.netCfg}); err != nil || !res.OK {
		t.Fatalf("initial Setup = (%#v, %v)", res, err)
	}

	updated := makeDG2DisabledPresetFixture(t, true)
	upRes, err := Update(home, UpdateOptions{CurrentVersion: "3.0.0", StateDir: stateDir, Net: updated.netCfg})
	if err != nil {
		t.Fatalf("Update failed: %v", err)
	}
	if slices.Contains(upRes.ActivatedGlobalPresets, "official/strict") {
		t.Fatalf("UpdateResult.ActivatedGlobalPresets = %v, must not contain disabled preset %q", upRes.ActivatedGlobalPresets, "official/strict")
	}

	assertPresetInstalled(t, home, "official/strict")

	lock, err := ReadAppsLock(home)
	if err != nil {
		t.Fatalf("ReadAppsLock: %v", err)
	}
	lockedApps, _ := lock["apps"].(map[string]any)
	if _, ok := lockedApps["strict-guard"]; !ok {
		t.Fatalf("apps.lock.json missing strict-guard (installed: %v)", lockedApps)
	}

	strictEntries := findHomePresetEntries(t, home, "official", "strict")
	if len(strictEntries) != 1 {
		t.Fatalf("home config official/strict entries = %d, want 1 (%#v)", len(strictEntries), strictEntries)
	}
	if en, exists := strictEntries[0]["enabled"]; !exists || en != false {
		t.Fatalf("official/strict enabled = %#v (exists=%v), want false", en, exists)
	}

	_, resolvedCfg, err := ResolveGlobalConfig(home, lock)
	if err != nil {
		t.Fatalf("ResolveGlobalConfig: %v", err)
	}
	assertResolvedAppInactive(t, resolvedCfg, "strict-guard")
}
