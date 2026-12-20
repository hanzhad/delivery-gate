package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func installScopedApp(t *testing.T, homeDir, name string, mf map[string]any, extraFiles map[string][]byte) {
	t.Helper()
	appDir := filepath.Join(homeDir, "apps", name)
	if err := os.MkdirAll(appDir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", appDir, err)
	}
	files := map[string]any{}
	writeFile := func(rel string, data []byte) {
		fp := filepath.Join(appDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(fp), 0o755); err != nil {
			t.Fatalf("mkdir parent %s: %v", fp, err)
		}
		if err := os.WriteFile(fp, data, 0o600); err != nil {
			t.Fatalf("write %s: %v", fp, err)
		}
		h, err := SHA256File(fp)
		if err != nil {
			t.Fatalf("hash %s: %v", fp, err)
		}
		files[rel] = h
	}
	kind := "script"
	entrypoint := "run.sh"
	if k, _ := mf["kind"].(string); k == "skill" {
		kind = "skill"
		entrypoint = ""
	} else {
		writeFile("run.sh", []byte("#!/bin/sh\necho ok\n"))
	}
	for rel, data := range extraFiles {
		writeFile(rel, data)
	}
	mfCopy := map[string]any{
		"name":        name,
		"api_version": 1,
		"version":     "1.0.0",
	}
	for k, v := range mf {
		mfCopy[k] = v
	}
	mfBytes, err := json.Marshal(mfCopy)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	writeFile("app.json", mfBytes)
	_, err = UpdateAppsLock(homeDir, func(lock map[string]any) error {
		apps, _ := lock["apps"].(map[string]any)
		if apps == nil {
			apps = map[string]any{}
			lock["apps"] = apps
		}
		apps[name] = map[string]any{
			"version": "1.0.0", "source": "official", "source_url": "", "platform": "any",
			"installed_at": "2026-12-20T00:00:00Z", "api_version": 1, "kind": kind,
			"entrypoint": entrypoint, "files": files,
		}
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateAppsLock(%s): %v", name, err)
	}
}

func installDirPreset(t *testing.T, homeDir, provider, name string, presetObj map[string]any, agentsMD string) {
	t.Helper()
	pDir := filepath.Join(homeDir, "presets", provider, name)
	if err := os.MkdirAll(pDir, 0o755); err != nil {
		t.Fatalf("mkdir preset: %v", err)
	}
	pBytes, err := json.Marshal(presetObj)
	if err != nil {
		t.Fatalf("marshal preset: %v", err)
	}
	pPath := filepath.Join(pDir, "preset.json")
	if err := os.WriteFile(pPath, pBytes, 0o600); err != nil {
		t.Fatalf("write preset.json: %v", err)
	}
	pHash, err := SHA256File(pPath)
	if err != nil {
		t.Fatalf("hash preset.json: %v", err)
	}
	files := map[string]any{"preset.json": pHash}
	if agentsMD != "" {
		aPath := filepath.Join(pDir, "AGENTS.md")
		if err := os.WriteFile(aPath, []byte(agentsMD), 0o600); err != nil {
			t.Fatalf("write preset AGENTS.md: %v", err)
		}
		aHash, err := SHA256File(aPath)
		if err != nil {
			t.Fatalf("hash preset AGENTS.md: %v", err)
		}
		files["AGENTS.md"] = aHash
	}
	_, err = UpdateAppsLock(homeDir, func(lock map[string]any) error {
		presets, _ := lock["presets"].(map[string]any)
		if presets == nil {
			presets = map[string]any{}
			lock["presets"] = presets
		}
		presets[provider+"/"+name] = map[string]any{
			"version": "3", "source": provider,
			"path":   "presets/" + provider + "/" + name + "/preset.json",
			"sha256": pHash, "files": files, "installed_at": "2026-12-20T00:00:00Z",
		}
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateAppsLock preset: %v", err)
	}
}

func TestHomeConfigV3ValidationAndAtomicity(t *testing.T) {
	homeDir := t.TempDir()
	installScopedApp(t, homeDir, "glob-skill", map[string]any{
		"kind": "skill", "provides": []any{"skill"}, "scopes": []any{"global", "project"},
	}, map[string][]byte{"SKILL.md": []byte("# Global Skill\n")})
	installScopedApp(t, homeDir, "proj-only", map[string]any{
		"provides": []any{"reviewer"},
	}, nil)

	// Legacy config without version remains valid.
	legacyBytes := []byte(`{"harnesses":["h-one"],"rules_dir":"/tmp/rules"}`)
	cfgPath := filepath.Join(homeDir, "config.json")
	if err := os.WriteFile(cfgPath, legacyBytes, 0o600); err != nil {
		t.Fatalf("write legacy config: %v", err)
	}
	hc, err := LoadHomeConfig(homeDir)
	if err != nil || hc.Version != 0 || len(hc.Harnesses) != 1 || hc.Harnesses[0] != "h-one" {
		t.Fatalf("LoadHomeConfig(legacy) = (%+v, %v)", hc, err)
	}

	// Unknown top-level key rejected by LoadHomeConfig.
	if err := os.WriteFile(cfgPath, []byte(`{"version":3,"harnesses":[],"bogus":true}`), 0o600); err != nil {
		t.Fatalf("write unknown key config: %v", err)
	}
	_, err = LoadHomeConfig(homeDir)
	var te *TrustError
	if !errors.As(err, &te) || te.Code != "CONFIG_ERROR" {
		t.Fatalf("LoadHomeConfig(unknown key) err = %v, want TrustError(CONFIG_ERROR)", err)
	}

	// SaveHomeConfig writes valid v3 config atomically.
	savedHC, savedCfg, err := SaveHomeConfig(homeDir, map[string]any{
		"version":   3,
		"harnesses": []any{"h-one"},
		"apps":      map[string]any{"glob-skill": map[string]any{}},
	})
	if err != nil || savedHC.Version != 3 || len(savedCfg.Apps) != 1 || savedCfg.Apps[0].App != "glob-skill" {
		t.Fatalf("SaveHomeConfig(valid) = (%+v, %+v, %v)", savedHC, savedCfg, err)
	}
	beforeBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read saved config.json: %v", err)
	}

	// Failure atomicity: rejecting unknown key or project-only app leaves config.json untouched.
	for _, bad := range []map[string]any{
		{"version": 3, "unexpected": 1},
		{"version": 3, "apps": map[string]any{"proj-only": map[string]any{}}},
		{"version": 2, "apps": map[string]any{"glob-skill": map[string]any{}}},
	} {
		if _, _, err := SaveHomeConfig(homeDir, bad); err == nil {
			t.Fatalf("SaveHomeConfig(%v) succeeded, want error", bad)
		}
		afterBytes, err := os.ReadFile(cfgPath)
		if err != nil {
			t.Fatalf("read config.json after failed save: %v", err)
		}
		if !bytes.Equal(beforeBytes, afterBytes) {
			t.Fatalf("SaveHomeConfig mutated config.json on error")
		}
	}
}

func TestDoctorHomeConfigCheck(t *testing.T) {
	findCheck := func(res DoctorResult, id string) (DoctorCheck, bool) {
		for _, c := range res.Checks {
			if c.ID == id {
				return c, true
			}
		}
		return DoctorCheck{}, false
	}

	homeDir := t.TempDir()
	installScopedApp(t, homeDir, "glob-app", map[string]any{
		"kind": "skill", "provides": []any{"skill"}, "scopes": []any{"global"},
	}, map[string][]byte{"SKILL.md": []byte("# Global\n")})
	installScopedApp(t, homeDir, "proj-app", map[string]any{
		"provides": []any{"reviewer"},
	}, nil)

	// Valid v3 home config passes home_config check.
	if _, _, err := SaveHomeConfig(homeDir, map[string]any{
		"version": 3,
		"apps":    map[string]any{"glob-app": map[string]any{}},
	}); err != nil {
		t.Fatalf("SaveHomeConfig: %v", err)
	}
	docOK := Doctor(homeDir)
	chk, found := findCheck(docOK, "home_config")
	if !found || !chk.OK || !docOK.OK {
		t.Fatalf("Doctor(valid) = %+v, home_config=(%+v, %v)", docOK, chk, found)
	}

	cfgPath := filepath.Join(homeDir, "config.json")
	badCases := []struct {
		id    string
		setup func(t *testing.T)
	}{
		{
			id: "corrupt JSON",
			setup: func(t *testing.T) {
				if err := os.WriteFile(cfgPath, []byte("{corrupt"), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			id: "unknown top-level key",
			setup: func(t *testing.T) {
				if err := os.WriteFile(cfgPath, []byte(`{"version":3,"extra_key":1}`), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			id: "invalid global app scope",
			setup: func(t *testing.T) {
				if err := os.WriteFile(cfgPath, []byte(`{"version":3,"apps":{"proj-app":{}}}`), 0o600); err != nil {
					t.Fatal(err)
				}
			},
		},
		{
			id: "symlink config.json",
			setup: func(t *testing.T) {
				target := filepath.Join(t.TempDir(), "real.json")
				if err := os.WriteFile(target, []byte(`{"version":3}`), 0o600); err != nil {
					t.Fatal(err)
				}
				_ = os.Remove(cfgPath)
				if err := os.Symlink(target, cfgPath); err != nil {
					t.Fatal(err)
				}
			},
		},
	}
	for _, tc := range badCases {
		t.Run(tc.id, func(t *testing.T) {
			_ = os.Remove(cfgPath)
			tc.setup(t)
			res := Doctor(homeDir)
			c, ok := findCheck(res, "home_config")
			if !ok || c.OK || res.OK {
				t.Fatalf("Doctor(%s) = %+v, home_config=(%+v, %v), want failed", tc.id, res, c, ok)
			}
		})
	}
}

func TestSyncGlobalRulesWireSeamCapabilitySkipAndIsolation(t *testing.T) {
	homeDir := t.TempDir()
	stateDir := filepath.Join(homeDir, "state")
	rulesDir := filepath.Join(homeDir, "fallback-rules")

	installScopedApp(t, homeDir, "capable-h", map[string]any{
		"provides":     []any{"harness"},
		"capabilities": []any{"global_rules_sync"},
	}, nil)
	installScopedApp(t, homeDir, "legacy-h", map[string]any{
		"provides": []any{"harness"},
	}, nil)
	installScopedApp(t, homeDir, "fast-skill", map[string]any{
		"kind": "skill", "provides": []any{"skill"}, "scopes": []any{"global", "project"},
	}, map[string][]byte{
		"AGENTS.md":            []byte("# Fast Skill Rules\n"),
		"SKILL.md":             []byte("# Fast Skill\n"),
		"references/guide.md":  []byte("ref guide\n"),
		"templates/matrix.txt": []byte("tpl matrix\n"),
		"assets/badge.svg":     []byte("<svg/>\n"),
	})
	installDirPreset(t, homeDir, "official", "host-safety", map[string]any{
		"version": 3,
		"apps":    map[string]any{"fast-skill": map[string]any{}},
	}, "# Host Safety Preset\n")

	if _, _, err := SaveHomeConfig(homeDir, map[string]any{
		"version":   3,
		"harnesses": []any{"capable-h", "legacy-h"},
		"rules_dir": rulesDir,
		"presets":   []any{map[string]any{"app": "official", "name": "host-safety"}},
	}); err != nil {
		t.Fatalf("SaveHomeConfig: %v", err)
	}

	type wireRuleDoc struct {
		App      string            `json:"app"`
		AgentsMD string            `json:"agents_md"`
		SkillMD  string            `json:"skill_md,omitempty"`
		Files    map[string]string `json:"files,omitempty"`
	}
	type wirePresetDoc struct {
		Preset   string `json:"preset"`
		Provider string `json:"provider"`
		Name     string `json:"name"`
		AgentsMD string `json:"agents_md"`
	}
	type wirePayload struct {
		Scope           string          `json:"scope"`
		ProjectRoot     string          `json:"project_root,omitempty"`
		Repo            string          `json:"repo"`
		DefaultBranch   string          `json:"default_branch"`
		DeliveryGateBin string          `json:"delivery_gate_bin"`
		OSName          string          `json:"os_name"`
		ActiveApps      []string        `json:"active_apps"`
		Apps            []wireRuleDoc   `json:"apps"`
		Presets         []wirePresetDoc `json:"presets"`
	}

	var calledHarnesses []string
	var decoded wirePayload
	gitCalled := false

	res, err := SyncGlobalRules(context.Background(), SyncRulesOptions{
		Env: &RuntimeEnv{HomeDir: homeDir, StateDir: stateDir},
		GitRunner: func(_ context.Context, _ string, _ ...string) (string, error) {
			gitCalled = true
			return "", nil
		},
		HarnessSync: func(_ context.Context, harnessName string, req HarnessSyncRequest) (map[string]any, error) {
			calledHarnesses = append(calledHarnesses, harnessName)
			raw, err := json.Marshal(buildHarnessSyncParams(req))
			if err != nil {
				return nil, err
			}
			dec := json.NewDecoder(bytes.NewReader(raw))
			dec.DisallowUnknownFields()
			if err := dec.Decode(&decoded); err != nil {
				t.Fatalf("strict wire decode failed: %v (raw=%s)", err, string(raw))
			}
			return map[string]any{"ok": true, "written": []string{"global/dg-fast-skill.md"}, "pruned": []string{}}, nil
		},
	})
	if err != nil {
		t.Fatalf("SyncGlobalRules unexpected err: %v", err)
	}
	if !res.OK || res.Scope != "global" {
		t.Fatalf("res = %+v, want OK with scope=global", res)
	}
	if !slices.Equal(calledHarnesses, []string{"capable-h"}) {
		t.Fatalf("called harnesses = %v, want [capable-h]", calledHarnesses)
	}
	if !slices.Equal(res.Skipped, []string{"legacy-h"}) || len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "legacy-h") {
		t.Fatalf("skipped/warnings = (%v, %v), want legacy-h skipped with warning", res.Skipped, res.Warnings)
	}
	if decoded.Scope != "global" || decoded.ProjectRoot != "" {
		t.Fatalf("wire scope/project_root = (%q, %q), want (global, empty)", decoded.Scope, decoded.ProjectRoot)
	}
	if len(decoded.Apps) != 1 || decoded.Apps[0].App != "fast-skill" {
		t.Fatalf("wire apps = %+v, want [fast-skill]", decoded.Apps)
	}
	if decoded.Apps[0].Files["references/guide.md"] != "ref guide\n" ||
		decoded.Apps[0].Files["templates/matrix.txt"] != "tpl matrix\n" ||
		decoded.Apps[0].Files["assets/badge.svg"] != "<svg/>\n" {
		t.Fatalf("wire static files = %+v, want references/templates/assets", decoded.Apps[0].Files)
	}
	if len(decoded.Presets) != 1 || decoded.Presets[0].Preset != "official/host-safety" || decoded.Presets[0].AgentsMD != "# Host Safety Preset\n" {
		t.Fatalf("wire presets = %+v, want official/host-safety", decoded.Presets)
	}
	if gitCalled {
		t.Errorf("SyncGlobalRules must skip ensureGitExclude")
	}
	if _, err := os.Stat(KnownProjectsPath(stateDir)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("SyncGlobalRules must not write known-projects.json")
	}
	if _, err := os.Stat(rulesDir); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("SyncGlobalRules must skip rules_dir fallback")
	}
}

func TestSyncGlobalRulesSizeCapBVA(t *testing.T) {
	cases := []struct {
		id     string
		files  map[string][]byte
		wantOK bool
	}{
		{
			id:     "AGENTS.md L-1 (24575 bytes) passes",
			files:  map[string][]byte{"AGENTS.md": bytes.Repeat([]byte("a"), 24575)},
			wantOK: true,
		},
		{
			id:     "AGENTS.md L (24576 bytes) passes",
			files:  map[string][]byte{"AGENTS.md": bytes.Repeat([]byte("a"), 24576)},
			wantOK: true,
		},
		{
			id:     "AGENTS.md L+1 (24577 bytes) rejected",
			files:  map[string][]byte{"AGENTS.md": bytes.Repeat([]byte("a"), 24577)},
			wantOK: false,
		},
		{
			id: "static file L-1 (524287 bytes) passes",
			files: map[string][]byte{
				"SKILL.md":          []byte("# S\n"),
				"references/big.md": bytes.Repeat([]byte("b"), 524287),
			},
			wantOK: true,
		},
		{
			id: "static file L (524288 bytes) passes",
			files: map[string][]byte{
				"SKILL.md":          []byte("# S\n"),
				"references/big.md": bytes.Repeat([]byte("b"), 524288),
			},
			wantOK: true,
		},
		{
			id: "static file L+1 (524289 bytes) rejected",
			files: map[string][]byte{
				"SKILL.md":          []byte("# S\n"),
				"references/big.md": bytes.Repeat([]byte("b"), 524289),
			},
			wantOK: false,
		},
		{
			id: "total static files L (2097152 bytes) passes",
			files: map[string][]byte{
				"SKILL.md":         []byte("# S\n"),
				"references/1.md":  bytes.Repeat([]byte("c"), 524288),
				"references/2.md":  bytes.Repeat([]byte("c"), 524288),
				"templates/3.txt":  bytes.Repeat([]byte("c"), 524288),
				"assets/4.svg":     bytes.Repeat([]byte("c"), 524288),
			},
			wantOK: true,
		},
		{
			id: "total static files L+1 (2097153 bytes) rejected",
			files: map[string][]byte{
				"SKILL.md":         []byte("# S\n"),
				"references/1.md":  bytes.Repeat([]byte("c"), 524288),
				"references/2.md":  bytes.Repeat([]byte("c"), 524288),
				"templates/3.txt":  bytes.Repeat([]byte("c"), 524288),
				"assets/4.svg":     bytes.Repeat([]byte("c"), 524288),
				"assets/extra.txt": []byte("x"),
			},
			wantOK: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			homeDir := t.TempDir()
			installScopedApp(t, homeDir, "h1", map[string]any{
				"provides":     []any{"harness"},
				"capabilities": []any{"global_rules_sync"},
			}, nil)
			installScopedApp(t, homeDir, "cap-skill", map[string]any{
				"provides": []any{"guard"}, "scopes": []any{"global"},
			}, tc.files)
			if _, _, err := SaveHomeConfig(homeDir, map[string]any{
				"version":   3,
				"harnesses": []any{"h1"},
				"apps":      map[string]any{"cap-skill": map[string]any{}},
			}); err != nil {
				t.Fatalf("SaveHomeConfig: %v", err)
			}
			_, err := SyncGlobalRules(context.Background(), SyncRulesOptions{
				Env: &RuntimeEnv{HomeDir: homeDir, StateDir: filepath.Join(homeDir, "state")},
				HarnessSync: func(_ context.Context, _ string, _ HarnessSyncRequest) (map[string]any, error) {
					return map[string]any{"ok": true, "written": []string{}, "pruned": []string{}}, nil
				},
			})
			if tc.wantOK {
				if err != nil {
					t.Fatalf("SyncGlobalRules unexpected err: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("SyncGlobalRules succeeded, want size cap error")
			}
		})
	}
}

func TestCLIGlobalFlagArityAndMultiTickLifecycle(t *testing.T) {
	homeDir := t.TempDir()
	t.Cleanup(func() { _ = ClearReadonlyTree(homeDir) })
	projRoot := t.TempDir()

	// Seed a capable harness and a fake HTTP catalog with one global pure skill and one project-only app.
	installScopedApp(t, homeDir, "cap-h", map[string]any{
		"provides":     []any{"harness"},
		"capabilities": []any{"global_rules_sync"},
	}, nil)
	if _, _, err := SaveHomeConfig(homeDir, map[string]any{
		"version":   3,
		"harnesses": []any{"cap-h"},
	}); err != nil {
		t.Fatalf("SaveHomeConfig: %v", err)
	}

	skillMD := []byte("# Global Skill\n")
	refMD := []byte("reference content\n")
	skillMFBytes, _ := json.Marshal(map[string]any{
		"schema": 1, "api_version": 1, "name": "fast-skill", "version": "1.0.0",
		"kind": "skill", "provides": []any{"skill"}, "scopes": []any{"global", "project"},
		"files": map[string]any{
			"SKILL.md":            shaHex(skillMD),
			"references/guide.md": shaHex(refMD),
		},
	})
	projRun := []byte("#!/bin/sh\necho ok\n")
	projMFBytes, _ := json.Marshal(map[string]any{
		"schema": 1, "api_version": 1, "name": "proj-only", "version": "1.0.0",
		"provides": []any{"reviewer"}, "entrypoint": "run.sh",
		"files": map[string]any{"run.sh": shaHex(projRun)},
	})
	idxBytes, _ := json.Marshal(map[string]any{
		"schema": 1,
		"apps": map[string]any{
			"fast-skill": map[string]any{
				"version": "1.0.0", "manifest_url": "apps/fast-skill/app.json", "manifest_sha256": shaHex(skillMFBytes),
			},
			"proj-only": map[string]any{
				"version": "1.0.0", "manifest_url": "apps/proj-only/app.json", "manifest_sha256": shaHex(projMFBytes),
			},
		},
	})
	urls := map[string][]byte{
		"https://cdn.example.test/index.json":                       idxBytes,
		"https://cdn.example.test/apps/fast-skill/app.json":         skillMFBytes,
		"https://cdn.example.test/apps/fast-skill/SKILL.md":         skillMD,
		"https://cdn.example.test/apps/fast-skill/references/guide.md": refMD,
		"https://cdn.example.test/apps/proj-only/app.json":          projMFBytes,
		"https://cdn.example.test/apps/proj-only/run.sh":            projRun,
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

	var syncHistory [][]string
	fakeSync := func(_ context.Context, _ string, req HarnessSyncRequest) (map[string]any, error) {
		names := make([]string, 0, len(req.Rules))
		for _, r := range req.Rules {
			names = append(names, r.App)
		}
		syncHistory = append(syncHistory, names)
		if len(names) == 0 {
			return map[string]any{"ok": true, "written": []string{}, "pruned": []string{"dg-fast-skill.md"}}, nil
		}
		return map[string]any{"ok": true, "written": []string{"dg-fast-skill.md"}, "pruned": []string{}}, nil
	}

	runCmd := func(sub string, args []string, stdin string) (int, map[string]any) {
		cli, out, _ := newTestCLI(t, homeDir, projRoot, stdin)
		cli.Net = netCfg
		cli.HarnessSync = fakeSync
		rc := RunAdminSubcommand(context.Background(), cli, sub, args, "")
		return rc, decodeCLIJSON(t, out)
	}

	// Flag conflict matrix: --global/-g with --project-root must fail with INVALID_ARGS.
	conflictCases := []struct {
		sub  string
		args []string
	}{
		{"config", []string{"get", "-g", "--project-root", projRoot, "--json"}},
		{"config", []string{"set", "--global", "--project-root", projRoot, "--stdin-json", "--json"}},
		{"rules", []string{"sync", "-g", "--project-root", projRoot, "--json"}},
	}
	for _, tc := range conflictCases {
		rc, pay := runCmd(tc.sub, tc.args, `{}`)
		if rc == 0 || pay["code"] != "INVALID_ARGS" {
			t.Fatalf("%s %v -> rc=%d pay=%v, want rc!=0 INVALID_ARGS", tc.sub, tc.args, rc, pay)
		}
	}

	// app install proj-only -g rejects project-only scope and leaves home config unchanged.
	cfgPath := filepath.Join(homeDir, "config.json")
	beforeCfg, _ := os.ReadFile(cfgPath)
	rc, pay := runCmd("app", []string{"install", "proj-only", "-g", "--json"}, "")
	if rc == 0 || pay["code"] != "CONFIG_ERROR" {
		t.Fatalf("app install proj-only -g -> rc=%d pay=%v, want CONFIG_ERROR", rc, pay)
	}
	afterCfg, _ := os.ReadFile(cfgPath)
	if !bytes.Equal(beforeCfg, afterCfg) {
		t.Fatalf("failed app install -g mutated home config.json")
	}

	// Tick 1: app install fast-skill -g activates globally and triggers global sync.
	rc, pay = runCmd("app", []string{"install", "fast-skill", "-g", "--json"}, "")
	if rc != 0 || pay["ok"] != true || pay["global"] != true {
		t.Fatalf("Tick 1 app install -g -> rc=%d pay=%v", rc, pay)
	}

	// Tick 2: config get -g and rules sync -g reflect active fast-skill.
	rc, pay = runCmd("config", []string{"get", "-g", "--json"}, "")
	if rc != 0 || pay["scope"] != "global" {
		t.Fatalf("Tick 2 config get -g -> rc=%d pay=%v", rc, pay)
	}
	rc, pay = runCmd("rules", []string{"sync", "-g", "--json"}, "")
	if rc != 0 || pay["scope"] != "global" {
		t.Fatalf("Tick 2 rules sync -g -> rc=%d pay=%v", rc, pay)
	}

	// Tick 3: config set -g disabling fast-skill prunes on sync.
	rc, pay = runCmd("config", []string{"set", "-g", "--stdin-json", "--json"},
		`{"version":3,"harnesses":["cap-h"],"apps":{"fast-skill":{"enabled":false}}}`)
	if rc != 0 || pay["ok"] != true {
		t.Fatalf("Tick 3 config set -g disable -> rc=%d pay=%v", rc, pay)
	}
	rc, pay = runCmd("rules", []string{"sync", "--global", "--json"}, "")
	if rc != 0 || pay["ok"] != true {
		t.Fatalf("Tick 3 rules sync --global -> rc=%d pay=%v", rc, pay)
	}

	// Tick 4: re-enable fast-skill, then app remove fast-skill prunes global binding and syncs.
	rc, pay = runCmd("config", []string{"set", "--global", "--stdin-json", "--json"},
		`{"version":3,"harnesses":["cap-h"],"apps":{"fast-skill":{}}}`)
	if rc != 0 || pay["ok"] != true {
		t.Fatalf("Tick 4 re-enable -> rc=%d pay=%v", rc, pay)
	}
	rc, pay = runCmd("app", []string{"remove", "fast-skill", "--json"}, "")
	if rc != 0 || pay["removed"] != "fast-skill" {
		t.Fatalf("Tick 4 app remove -> rc=%d pay=%v", rc, pay)
	}

	// Verify multi-tick sync history: [fast-skill], [fast-skill], [], [], [fast-skill], [].
	wantHistory := [][]string{
		{"fast-skill"},
		{"fast-skill"},
		{},
		{},
		{"fast-skill"},
		{},
	}
	if len(syncHistory) != len(wantHistory) {
		t.Fatalf("syncHistory len = %d (%v), want %d (%v)", len(syncHistory), syncHistory, len(wantHistory), wantHistory)
	}
	for i := range wantHistory {
		if !slices.Equal(syncHistory[i], wantHistory[i]) {
			t.Errorf("syncHistory[%d] = %v, want %v", i, syncHistory[i], wantHistory[i])
		}
	}
}
