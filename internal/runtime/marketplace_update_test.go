package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func setupUpdateTestEnv(t *testing.T) (home, stateDir, projDir string, netCfg MarketplaceNet, urls map[string][]byte, syncCalls *[]string, ctx *CLIContext, stdout, stderr *bytes.Buffer) {
	t.Helper()
	tmp := t.TempDir()
	home = filepath.Join(tmp, "dg-home")
	stateDir = filepath.Join(tmp, "dg-state")
	projDir = filepath.Join(tmp, "proj")
	localSrc := filepath.Join(tmp, "local-src")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	for _, d := range []string{home, stateDir, filepath.Join(projDir, ".delivery-gate"), localSrc} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	// Register local app that update must skip.
	if err := os.WriteFile(filepath.Join(localSrc, "run.sh"), []byte("#!/bin/sh\necho loc\n"), 0o700); err != nil {
		t.Fatalf("write local run.sh: %v", err)
	}
	if err := os.WriteFile(filepath.Join(localSrc, "app.json"), []byte(`{"schema":1,"api_version":1,"name":"loc-app","entrypoint":"run.sh"}`), 0o600); err != nil {
		t.Fatalf("write local app.json: %v", err)
	}
	if _, err := RegisterLocalApp(home, localSrc, RegisterLocalAppOptions{ConfirmOwner: true}); err != nil {
		t.Fatalf("register loc-app: %v", err)
	}

	// Build app artifacts for official catalog.
	offV1 := []byte("#!/bin/sh\necho off-v1\n")
	offMfV1, _ := json.Marshal(map[string]any{
		"schema": 1, "api_version": 1, "name": "off-app", "version": "1.0.0",
		"provides": []any{"forge"},
		"entrypoint": "run.sh", "files": map[string]any{"run.sh": shaHex(offV1)},
	})
	offV2 := []byte("#!/bin/sh\necho off-v2\n")
	offMfV2, _ := json.Marshal(map[string]any{
		"schema": 1, "api_version": 1, "name": "off-app", "version": "2.0.0",
		"provides": []any{"forge"},
		"entrypoint": "run.sh", "files": map[string]any{"run.sh": shaHex(offV2)},
	})

	pinV1 := []byte("#!/bin/sh\necho pin-v1\n")
	pinMfV1, _ := json.Marshal(map[string]any{
		"schema": 1, "api_version": 1, "name": "pinned-app", "version": "1.0.0",
		"entrypoint": "run.sh", "files": map[string]any{"run.sh": shaHex(pinV1)},
	})
	pinV2 := []byte("#!/bin/sh\necho pin-v2\n")
	pinMfV2, _ := json.Marshal(map[string]any{
		"schema": 1, "api_version": 1, "name": "pinned-app", "version": "2.0.0",
		"min_engine_version": "9.0.0",
		"entrypoint":         "run.sh", "files": map[string]any{"run.sh": shaHex(pinV2)},
	})

	apiV1 := []byte("#!/bin/sh\necho api-v1\n")
	apiMfV1, _ := json.Marshal(map[string]any{
		"schema": 1, "api_version": 1, "name": "api2-app", "version": "1.0.0",
		"entrypoint": "run.sh", "files": map[string]any{"run.sh": shaHex(apiV1)},
	})
	apiV2 := []byte("#!/bin/sh\necho api-v2\n")
	apiMfV2, _ := json.Marshal(map[string]any{
		"schema": 1, "api_version": 2, "name": "api2-app", "version": "2.0.0",
		"entrypoint": "run.sh", "files": map[string]any{"run.sh": shaHex(apiV2)},
	})

	skillMD := []byte("# Missing Skill\nUse carefully.\n")
	skillMf, _ := json.Marshal(map[string]any{
		"schema": 1, "api_version": 1, "name": "missing-skill", "version": "1.0.0",
		"provides": []any{"skill"}, "scopes": []any{"global", "project"},
		"files": map[string]any{"SKILL.md": shaHex(skillMD)},
	})

	incompatNewMD := []byte("# Future Skill\nRequires v9.\n")
	incompatNewMf, _ := json.Marshal(map[string]any{
		"schema": 1, "api_version": 1, "name": "incompat-new", "version": "1.0.0",
		"min_engine_version": "9.0.0",
		"provides":           []any{"skill"}, "scopes": []any{"global", "project"},
		"files": map[string]any{"SKILL.md": shaHex(incompatNewMD)},
	})

	offPresetV1 := []byte(`{"version":4,"roles":{}}`)
	offPresetV2 := []byte(`{"version":4,"roles":{},"requires_apps":["missing-skill","incompat-new"],"tags":["v2"]}`)
	privPresetV1 := []byte(`{"version":4,"roles":{}}`)
	privPresetV2 := []byte(`{"version":4,"roles":{},"tags":["priv-v2"]}`)

	idxV1, _ := json.Marshal(map[string]any{
		"schema": 1,
		"apps": map[string]any{
			"off-app": map[string]any{
				"version": "1.0.0", "api_version": 1,
				"manifest_url": "https://cdn.example.test/apps/off-app/app.json", "manifest_sha256": shaHex(offMfV1),
			},
			"pinned-app": map[string]any{
				"version": "1.0.0", "api_version": 1,
				"manifest_url": "https://cdn.example.test/apps/pinned-app/app.json", "manifest_sha256": shaHex(pinMfV1),
			},
			"api2-app": map[string]any{
				"version": "1.0.0", "api_version": 1,
				"manifest_url": "https://cdn.example.test/apps/api2-app/app.json", "manifest_sha256": shaHex(apiMfV1),
			},
		},
		"presets": map[string]any{
			"base": map[string]any{"version": "1.0.0", "url": "presets/base.json", "sha256": shaHex(offPresetV1)},
		},
	})
	privIdxV1, _ := json.Marshal(map[string]any{
		"schema":  1,
		"apps":    map[string]any{},
		"presets": map[string]any{"team": map[string]any{"version": "1.0.0", "url": "presets/team.json", "sha256": shaHex(privPresetV1)}},
	})

	urls = map[string][]byte{
		"https://cdn.example.test/index.json":                     idxV1,
		"https://cdn.example.test/apps/off-app/app.json":          offMfV1,
		"https://cdn.example.test/apps/off-app/run.sh":            offV1,
		"https://cdn.example.test/apps/pinned-app/app.json":       pinMfV1,
		"https://cdn.example.test/apps/pinned-app/run.sh":         pinV1,
		"https://cdn.example.test/apps/api2-app/app.json":         apiMfV1,
		"https://cdn.example.test/apps/api2-app/run.sh":           apiV1,
		"https://cdn.example.test/apps/missing-skill/app.json":    skillMf,
		"https://cdn.example.test/apps/missing-skill/SKILL.md":    skillMD,
		"https://cdn.example.test/apps/incompat-new/app.json":     incompatNewMf,
		"https://cdn.example.test/apps/incompat-new/SKILL.md":     incompatNewMD,
		"https://cdn.example.test/presets/base.json":              offPresetV1,
		"https://priv.example.test/index.json":                    privIdxV1,
		"https://priv.example.test/presets/team.json":             privPresetV1,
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

	if _, err := AddSource(home, "https://priv.example.test/index.json", "priv", "main"); err != nil {
		t.Fatalf("AddSource priv: %v", err)
	}
	for _, nm := range []string{"off-app", "pinned-app", "api2-app"} {
		if _, err := InstallApp(home, nm, InstallAppOptions{Net: netCfg}); err != nil {
			t.Fatalf("InstallApp %s: %v", nm, err)
		}
	}
	if _, err := UpdatePresets(home, UpdatePresetsOptions{Ref: "official/base", Net: netCfg}); err != nil {
		t.Fatalf("install official/base: %v", err)
	}
	if _, err := UpdatePresets(home, UpdatePresetsOptions{Ref: "priv/team", Net: netCfg}); err != nil {
		t.Fatalf("install priv/team: %v", err)
	}

	// Activate official/base globally and write a minimal project config.
	if _, _, err := SaveHomeConfig(home, map[string]any{
		"version": 4,
		"presets": []any{map[string]any{"app": "official", "name": "base"}},
	}); err != nil {
		t.Fatalf("SaveHomeConfig: %v", err)
	}
	if err := os.WriteFile(filepath.Join(projDir, ".delivery-gate", "config.json"), []byte(`{"version":4,"repo":"o/r","default_branch":"main","presets":[{"app":"priv","name":"team"}],"apps":{"off-app":{"enabled":true}}}`), 0o600); err != nil {
		t.Fatalf("write project config: %v", err)
	}
	if _, err := writeKnownProjectsMap(stateDir, map[string]KnownProject{
		projDir: {ProjectRoot: projDir, Repo: "o/r", ProjectSlug: "o-r", UpdatedAt: "2026-01-01T00:00:00Z"},
	}); err != nil {
		t.Fatalf("writeKnownProjectsMap: %v", err)
	}

	// Publish v2 catalogs.
	idxV2, _ := json.Marshal(map[string]any{
		"schema": 1,
		"apps": map[string]any{
			"off-app": map[string]any{
				"version": "2.0.0", "api_version": 1, "min_engine_version": "3.0.0",
				"manifest_url": "https://cdn.example.test/apps/off-app/app.json", "manifest_sha256": shaHex(offMfV2),
			},
			"pinned-app": map[string]any{
				"version": "2.0.0", "api_version": 1, "min_engine_version": "9.0.0",
				"manifest_url": "https://cdn.example.test/apps/pinned-app/app.json", "manifest_sha256": shaHex(pinMfV2),
			},
			"api2-app": map[string]any{
				"version": "2.0.0", "api_version": 2,
				"manifest_url": "https://cdn.example.test/apps/api2-app/app.json", "manifest_sha256": shaHex(apiMfV2),
			},
			"missing-skill": map[string]any{
				"version": "1.0.0", "api_version": 1,
				"manifest_url": "https://cdn.example.test/apps/missing-skill/app.json", "manifest_sha256": shaHex(skillMf),
			},
			"incompat-new": map[string]any{
				"version": "1.0.0", "api_version": 1, "min_engine_version": "9.0.0",
				"manifest_url": "https://cdn.example.test/apps/incompat-new/app.json", "manifest_sha256": shaHex(incompatNewMf),
			},
		},
		"presets": map[string]any{
			"base": map[string]any{"version": "2.0.0", "url": "presets/base.json", "sha256": shaHex(offPresetV2)},
		},
	})
	privIdxV2, _ := json.Marshal(map[string]any{
		"schema":  1,
		"apps":    map[string]any{},
		"presets": map[string]any{"team": map[string]any{"version": "2.0.0", "url": "presets/team.json", "sha256": shaHex(privPresetV2)}},
	})
	urls["https://cdn.example.test/index.json"] = idxV2
	urls["https://cdn.example.test/apps/off-app/app.json"] = offMfV2
	urls["https://cdn.example.test/apps/off-app/run.sh"] = offV2
	urls["https://cdn.example.test/apps/pinned-app/app.json"] = pinMfV2
	urls["https://cdn.example.test/apps/pinned-app/run.sh"] = pinV2
	urls["https://cdn.example.test/apps/api2-app/app.json"] = apiMfV2
	urls["https://cdn.example.test/apps/api2-app/run.sh"] = apiV2
	urls["https://cdn.example.test/presets/base.json"] = offPresetV2
	urls["https://priv.example.test/index.json"] = privIdxV2
	urls["https://priv.example.test/presets/team.json"] = privPresetV2

	calls := []string{}
	syncCalls = &calls
	stdout, stderr = &bytes.Buffer{}, &bytes.Buffer{}
	ctx = &CLIContext{
		Stdin:  strings.NewReader(""),
		Stdout: stdout,
		Stderr: stderr,
		Cwd:    tmp,
		Env:    ResolveRuntimeEnv(map[string]string{"DELIVERY_GATE_HOME": home, "PR_GATE_STATE_DIR": stateDir}),
		Net:    netCfg,
		HarnessSync: func(_ context.Context, name string, req HarnessSyncRequest) (map[string]any, error) {
			calls = append(calls, req.Scope+":"+name)
			return map[string]any{"written": []any{}, "pruned": []any{}}, nil
		},
	}
	return home, stateDir, projDir, netCfg, urls, syncCalls, ctx, stdout, stderr
}

func TestUpdateCommandFullFlow(t *testing.T) {
	origVer := Version
	Version = "3.0.0"
	t.Cleanup(func() { Version = origVer })

	home, _, _, _, _, _, ctx, out, errBuf := setupUpdateTestEnv(t)

	rc := RunCLI(ctx, []string{"update", "--json"})
	if rc != 0 {
		t.Fatalf("update --json rc=%d stdout=%q stderr=%q", rc, out.String(), errBuf.String())
	}
	var pay map[string]any
	if err := json.Unmarshal(out.Bytes(), &pay); err != nil {
		t.Fatalf("invalid json: %v (%q)", err, out.String())
	}
	if pay["ok"] != true {
		t.Fatalf("expected ok=true, got %#v", pay)
	}

	// Both presets updated to v2.
	presets, err := ListPresets(home)
	if err != nil {
		t.Fatalf("ListPresets: %v", err)
	}
	pVer := map[string]string{}
	for _, p := range presets {
		pVer[p.Ref] = p.Version
	}
	if pVer["official/base"] != "2.0.0" || pVer["priv/team"] != "2.0.0" {
		t.Fatalf("preset versions = %#v, want official/base=2.0.0 and priv/team=2.0.0", pVer)
	}

	// missing-skill installed with verified SHA256; off-app updated to v2; local app preserved;
	// incompatible apps skipped without modifying their lockfile versions.
	lock, err := ReadAppsLock(home)
	if err != nil {
		t.Fatalf("ReadAppsLock: %v", err)
	}
	apps := lock["apps"].(map[string]any)
	if strVal(apps["off-app"].(map[string]any)["version"]) != "2.0.0" {
		t.Fatalf("off-app version = %v, want 2.0.0", apps["off-app"].(map[string]any)["version"])
	}
	if _, ok := apps["missing-skill"]; !ok {
		t.Fatalf("missing-skill was not installed from preset requires_apps")
	}
	if _, err := VerifyInstalledApp(home, "missing-skill", lock); err != nil {
		t.Fatalf("VerifyInstalledApp missing-skill: %v", err)
	}
	if _, ok := apps["incompat-new"]; ok {
		t.Fatalf("incompat-new should not be installed when min_engine_version > current")
	}
	if strVal(apps["pinned-app"].(map[string]any)["version"]) != "1.0.0" {
		t.Fatalf("pinned-app version mutated to %v, want 1.0.0", apps["pinned-app"].(map[string]any)["version"])
	}
	if strVal(apps["api2-app"].(map[string]any)["version"]) != "1.0.0" {
		t.Fatalf("api2-app version mutated to %v, want 1.0.0", apps["api2-app"].(map[string]any)["version"])
	}
	if _, ok := apps["loc-app"]; !ok {
		t.Fatalf("local app loc-app disappeared")
	}

	skippedLocal := asStrSliceRT(pay["skipped_local"])
	if !slices.Contains(skippedLocal, "loc-app") {
		t.Fatalf("skipped_local = %v, want loc-app", skippedLocal)
	}
	if !strings.Contains(out.String(), "delivery-gate upgrade") {
		t.Fatalf("expected upgrade advice in JSON output, got %q", out.String())
	}
	if pay["synced_global"] != true {
		t.Fatalf("expected synced_global=true, got %#v", pay["synced_global"])
	}
	if n, ok := asIntStrict(pay["synced_projects"]); !ok || n != 1 {
		t.Fatalf("expected synced_projects=1, got %#v (warnings=%#v)", pay["synced_projects"], pay["warnings"])
	}
}

func TestUpdateCommandIncompatibleTextAdvice(t *testing.T) {
	origVer := Version
	Version = "3.0.0"
	t.Cleanup(func() { Version = origVer })

	_, _, _, _, _, _, ctx, out, errBuf := setupUpdateTestEnv(t)
	rc := RunCLI(ctx, []string{"update"})
	if rc != 0 {
		t.Fatalf("update text rc=%d stdout=%q stderr=%q", rc, out.String(), errBuf.String())
	}
	combined := out.String() + errBuf.String()
	for _, want := range []string{"pinned-app", "api2-app", "incompat-new", "delivery-gate upgrade"} {
		if !strings.Contains(combined, want) {
			t.Errorf("update text output missing %q: %q", want, combined)
		}
	}
}

func TestUpdateCommandPreservesNarrowSubcommands(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "dg-home")
	t.Cleanup(func() { _ = ClearReadonlyTree(home) })

	presetV1 := []byte(`{"version":4,"roles":{}}`)
	idx, _ := json.Marshal(map[string]any{
		"schema":  1,
		"apps":    map[string]any{},
		"presets": map[string]any{"base": map[string]any{"version": "1.0.0", "url": "presets/base.json", "sha256": shaHex(presetV1)}},
	})
	netCfg := MarketplaceNet{
		OfficialIndexURL: "https://cdn.example.test/index.json",
		HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
			switch rawURL {
			case "https://cdn.example.test/index.json":
				return idx, nil
			case "https://cdn.example.test/presets/base.json":
				return presetV1, nil
			default:
				return nil, errors.New("404: " + rawURL)
			}
		},
	}

	var out, errBuf bytes.Buffer
	cli := &CLIContext{
		Stdout: &out,
		Stderr: &errBuf,
		Cwd:    tmp,
		Env:    ResolveRuntimeEnv(map[string]string{"DELIVERY_GATE_HOME": home}),
		Net:    netCfg,
	}
	if rc := RunCLI(cli, []string{"preset", "update", "official/base", "--json"}); rc != 0 || !strings.Contains(out.String(), `"ok":true`) {
		t.Fatalf("preset update failed: rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
	}
	out.Reset()
	errBuf.Reset()
	if rc := RunCLI(cli, []string{"app", "update", "--json"}); rc != 0 || !strings.Contains(out.String(), `"ok":true`) {
		t.Fatalf("app update failed: rc=%d out=%q err=%q", rc, out.String(), errBuf.String())
	}
}

func TestUpdateRollsBackPresetAndLockOnAppInstallFailure(t *testing.T) {
	home, stateDir, _, netCfg, urls, _, _, _, _ := setupUpdateTestEnv(t)

	preSnap, err := ReadAppsLockSnapshot(home)
	if err != nil {
		t.Fatalf("ReadAppsLockSnapshot: %v", err)
	}
	preBaseEnt, ok := preSnap.PresetEntry("official/base")
	if !ok {
		t.Fatalf("missing pre-update official/base lock entry")
	}
	presetPath := filepath.Join(home, filepath.FromSlash(strVal(preBaseEnt["path"])))
	lockPath := filepath.Join(home, "apps.lock.json")
	prePreset, err := os.ReadFile(presetPath)
	if err != nil {
		t.Fatalf("read pre-update preset: %v", err)
	}
	preLock, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read pre-update apps.lock.json: %v", err)
	}

	// Corrupt missing-skill payload so InstallApp fails with sha256 mismatch
	// after official/base v2 introduces missing-skill via requires_apps.
	urls["https://cdn.example.test/apps/missing-skill/SKILL.md"] = []byte("corrupted payload\n")

	if _, err := Update(home, UpdateOptions{CurrentVersion: "3.0.0", StateDir: stateDir, Net: netCfg}); err == nil {
		t.Fatalf("expected Update to fail when missing-skill download has sha256 mismatch")
	}

	postPreset, err := os.ReadFile(presetPath)
	if err != nil {
		t.Fatalf("read post-failure preset: %v", err)
	}
	if !bytes.Equal(postPreset, prePreset) {
		t.Errorf("preset was not rolled back:\ngot:  %q\nwant: %q", postPreset, prePreset)
	}

	postLock, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read post-failure apps.lock.json: %v", err)
	}
	if !bytes.Equal(postLock, preLock) {
		t.Errorf("apps.lock.json was not rolled back:\ngot:  %s\nwant: %s", postLock, preLock)
	}
	if info, err := os.Stat(lockPath); err != nil {
		t.Fatalf("stat post-failure apps.lock.json: %v", err)
	} else if info.Mode().Perm() != 0o444 {
		t.Errorf("apps.lock.json mode = %#o, want 0444", info.Mode().Perm())
	}

	if _, err := os.Stat(filepath.Join(home, "apps", "missing-skill")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("expected broken app missing-skill to be absent from apps/, got err=%v", err)
	}
}

func readUpdateActivatedGlobalPresets(t *testing.T, res UpdateResult) []string {
	t.Helper()
	v := reflect.ValueOf(res).FieldByName("ActivatedGlobalPresets")
	if !v.IsValid() {
		t.Fatalf("UpdateResult missing ActivatedGlobalPresets field")
	}
	got, ok := v.Interface().([]string)
	if !ok {
		t.Fatalf("UpdateResult.ActivatedGlobalPresets has type %T, want []string", v.Interface())
	}
	return got
}

func addDefaultGlobalPresetToV2Catalog(t *testing.T, urls map[string][]byte, presetName, appName string) {
	t.Helper()
	var idx map[string]any
	if err := json.Unmarshal(urls["https://cdn.example.test/index.json"], &idx); err != nil {
		t.Fatalf("unmarshal v2 index: %v", err)
	}

	appMD := []byte("# Default Global Skill\nAuto-activated on update.\n")
	appMf, err := json.Marshal(map[string]any{
		"schema": 1, "api_version": 1, "name": appName, "version": "1.0.0",
		"provides": []any{"skill"}, "scopes": []any{"global", "project"},
		"files": map[string]any{"SKILL.md": shaHex(appMD)},
	})
	if err != nil {
		t.Fatalf("marshal %s manifest: %v", appName, err)
	}
	presetBytes, err := json.Marshal(map[string]any{
		"version":       4,
		"roles":         map[string]any{},
		"requires_apps": []any{appName},
	})
	if err != nil {
		t.Fatalf("marshal preset %s: %v", presetName, err)
	}

	appsMap := idx["apps"].(map[string]any)
	appsMap[appName] = map[string]any{
		"version":         "1.0.0",
		"api_version":     1,
		"manifest_url":    "https://cdn.example.test/apps/" + appName + "/app.json",
		"manifest_sha256": shaHex(appMf),
	}
	presetsMap := idx["presets"].(map[string]any)
	presetsMap[presetName] = map[string]any{
		"version":        "1.0.0",
		"url":            "presets/" + presetName + ".json",
		"sha256":         shaHex(presetBytes),
		"default_global": true,
	}

	updatedIdx, err := json.Marshal(idx)
	if err != nil {
		t.Fatalf("marshal updated v2 index: %v", err)
	}
	urls["https://cdn.example.test/index.json"] = updatedIdx
	urls["https://cdn.example.test/apps/"+appName+"/app.json"] = appMf
	urls["https://cdn.example.test/apps/"+appName+"/SKILL.md"] = appMD
	urls["https://cdn.example.test/presets/"+presetName+".json"] = presetBytes
}

func homeConfigHasPreset(t *testing.T, home, app, name string) bool {
	t.Helper()
	rawHC, err := loadHomeConfigRaw(home)
	if err != nil {
		t.Fatalf("loadHomeConfigRaw: %v", err)
	}
	items, _ := rawHC["presets"].([]any)
	for _, item := range items {
		pm, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if strVal(pm["app"]) == app && strVal(pm["name"]) == name {
			return true
		}
	}
	return false
}

func TestUpdateActivatesNewDefaultGlobalPreset(t *testing.T) {
	home, stateDir, _, netCfg, urls, _, _, _, _ := setupUpdateTestEnv(t)
	addDefaultGlobalPresetToV2Catalog(t, urls, "global-new", "dg-new-skill")

	res, err := Update(home, UpdateOptions{CurrentVersion: "3.0.0", StateDir: stateDir, Net: netCfg})
	if err != nil {
		t.Fatalf("Update failed: %v", err)
	}

	presets, err := ListPresets(home)
	if err != nil {
		t.Fatalf("ListPresets: %v", err)
	}
	foundPreset := false
	for _, p := range presets {
		if p.Ref == "official/global-new" {
			foundPreset = true
			break
		}
	}
	if !foundPreset {
		t.Errorf("expected official/global-new to be installed, got %+v", presets)
	}

	lock, err := ReadAppsLock(home)
	if err != nil {
		t.Fatalf("ReadAppsLock: %v", err)
	}
	apps := lock["apps"].(map[string]any)
	if _, ok := apps["dg-new-skill"]; !ok {
		t.Errorf("expected dg-new-skill to be installed in apps.lock.json")
	} else if _, err := VerifyInstalledApp(home, "dg-new-skill", lock); err != nil {
		t.Errorf("VerifyInstalledApp dg-new-skill: %v", err)
	}
	if !slices.Contains(res.InstalledApps, "dg-new-skill") {
		t.Errorf("InstalledApps = %v, want dg-new-skill", res.InstalledApps)
	}

	if !homeConfigHasPreset(t, home, "official", "global-new") {
		t.Errorf("expected official/global-new to be activated in config.json")
	}

	activated := readUpdateActivatedGlobalPresets(t, res)
	if !slices.Contains(activated, "official/global-new") {
		t.Errorf("ActivatedGlobalPresets = %v, want official/global-new", activated)
	}
}

func TestUpdateDoesNotReactivatePreviouslyInstalledDefaultGlobalPreset(t *testing.T) {
	home, stateDir, _, netCfg, urls, _, _, _, _ := setupUpdateTestEnv(t)

	// Mark already-installed official/base as default_global in the v2 catalog.
	var idx map[string]any
	if err := json.Unmarshal(urls["https://cdn.example.test/index.json"], &idx); err != nil {
		t.Fatalf("unmarshal v2 index: %v", err)
	}
	presetsMap := idx["presets"].(map[string]any)
	baseMeta := presetsMap["base"].(map[string]any)
	baseMeta["default_global"] = true
	updatedIdx, err := json.Marshal(idx)
	if err != nil {
		t.Fatalf("marshal updated v2 index: %v", err)
	}
	urls["https://cdn.example.test/index.json"] = updatedIdx

	// Simulate a user who previously removed official/base from config.json
	// while it remains recorded in pre-update apps.lock.json.
	if _, _, err := SaveHomeConfig(home, map[string]any{
		"version": 4,
		"presets": []any{},
	}); err != nil {
		t.Fatalf("SaveHomeConfig: %v", err)
	}

	res, err := Update(home, UpdateOptions{CurrentVersion: "3.0.0", StateDir: stateDir, Net: netCfg})
	if err != nil {
		t.Fatalf("Update failed: %v", err)
	}

	if homeConfigHasPreset(t, home, "official", "base") {
		t.Errorf("Update re-activated previously installed official/base in config.json")
	}
	activated := readUpdateActivatedGlobalPresets(t, res)
	if slices.Contains(activated, "official/base") {
		t.Errorf("ActivatedGlobalPresets unexpectedly contains official/base: %v", activated)
	}
}

func TestUpdateRollsBackOnNewDefaultGlobalPresetAppInstallFailure(t *testing.T) {
	home, stateDir, _, netCfg, urls, _, _, _, _ := setupUpdateTestEnv(t)
	addDefaultGlobalPresetToV2Catalog(t, urls, "global-new", "dg-new-skill")

	// Corrupt the new default_global preset's required app so InstallApp fails with sha256 mismatch.
	urls["https://cdn.example.test/apps/dg-new-skill/SKILL.md"] = []byte("corrupted payload\n")

	preSnap, err := ReadAppsLockSnapshot(home)
	if err != nil {
		t.Fatalf("ReadAppsLockSnapshot: %v", err)
	}
	preBaseEnt, ok := preSnap.PresetEntry("official/base")
	if !ok {
		t.Fatalf("missing pre-update official/base lock entry")
	}
	basePresetPath := filepath.Join(home, filepath.FromSlash(strVal(preBaseEnt["path"])))
	newPresetPath := filepath.Join(home, "presets", "official", "global-new.json")
	lockPath := filepath.Join(home, "apps.lock.json")
	cfgPath := filepath.Join(home, "config.json")

	preBasePreset, err := os.ReadFile(basePresetPath)
	if err != nil {
		t.Fatalf("read pre-update base preset: %v", err)
	}
	preLock, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read pre-update apps.lock.json: %v", err)
	}
	preCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read pre-update config.json: %v", err)
	}

	if _, err := Update(home, UpdateOptions{CurrentVersion: "3.0.0", StateDir: stateDir, Net: netCfg}); err == nil {
		t.Fatalf("expected Update to fail when dg-new-skill download has sha256 mismatch")
	}

	postBasePreset, err := os.ReadFile(basePresetPath)
	if err != nil {
		t.Fatalf("read post-failure base preset: %v", err)
	}
	if !bytes.Equal(postBasePreset, preBasePreset) {
		t.Errorf("base preset was not rolled back:\ngot:  %q\nwant: %q", postBasePreset, preBasePreset)
	}
	if _, err := os.Stat(newPresetPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("expected new preset global-new.json to be absent after rollback, got err=%v", err)
	}

	postLock, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read post-failure apps.lock.json: %v", err)
	}
	if !bytes.Equal(postLock, preLock) {
		t.Errorf("apps.lock.json was not rolled back:\ngot:  %s\nwant: %s", postLock, preLock)
	}
	if info, err := os.Stat(lockPath); err != nil {
		t.Fatalf("stat post-failure apps.lock.json: %v", err)
	} else if info.Mode().Perm() != 0o444 {
		t.Errorf("apps.lock.json mode = %#o, want 0444", info.Mode().Perm())
	}

	postCfg, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read post-failure config.json: %v", err)
	}
	if !bytes.Equal(postCfg, preCfg) {
		t.Errorf("config.json was not rolled back:\ngot:  %s\nwant: %s", postCfg, preCfg)
	}

	for _, appName := range []string{"dg-new-skill", "missing-skill"} {
		if _, err := os.Stat(filepath.Join(home, "apps", appName)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("expected app %s to be absent from apps/ after rollback, got err=%v", appName, err)
		}
	}
}
