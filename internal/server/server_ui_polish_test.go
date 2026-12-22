package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hanzhad/delivery-gate/internal/runtime"
)

func TestUpdatesLowercaseJSONFields(t *testing.T) {
	env, _, _, _ := setupTestEnv(t)

	// Import a local preset so both apps and presets arrays are populated.
	presetSrc := filepath.Join(t.TempDir(), "starter.json")
	if err := os.WriteFile(presetSrc, []byte(`{"version":4,"apps":{"demo-guard":{"enabled":true}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.ImportLocalPreset(env.HomeDir, presetSrc, "starter"); err != nil {
		t.Fatalf("ImportPreset: %v", err)
	}

	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	rec := doJSONReq(t, srv.Handler(), http.MethodGet, "/api/v1/updates", "", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/updates failed: %d %s", rec.Code, rec.Body.String())
	}

	var payload struct {
		Apps    []map[string]any `json:"apps"`
		Presets []map[string]any `json:"presets"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("unmarshal updates: %v", err)
	}
	if len(payload.Apps) == 0 {
		t.Fatalf("expected installed apps in /api/v1/updates, got none")
	}
	app0 := payload.Apps[0]
	if name, _ := app0["name"].(string); name != "demo-guard" {
		t.Fatalf("expected lowercase name=\"demo-guard\" in apps[0], got %#v", app0)
	}
	if ver, _ := app0["version"].(string); strings.TrimSpace(ver) == "" {
		t.Fatalf("expected lowercase version in apps[0], got %#v", app0)
	}
	if src, _ := app0["source"].(string); src != "local" {
		t.Fatalf("expected lowercase source=\"local\" in apps[0], got %#v", app0)
	}

	if len(payload.Presets) == 0 {
		t.Fatalf("expected installed presets in /api/v1/updates, got none")
	}
	pre0 := payload.Presets[0]
	if ref, _ := pre0["ref"].(string); ref != "local/starter" {
		t.Fatalf("expected lowercase ref=\"local/starter\" in presets[0], got %#v", pre0)
	}
	if src, _ := pre0["source"].(string); src != "local" {
		t.Fatalf("expected lowercase source=\"local\" in presets[0], got %#v", pre0)
	}
}

func TestInspectorReturnsAgentsAndSkillMarkdown(t *testing.T) {
	env, _, slug, srcApp := setupTestEnv(t)

	if err := os.WriteFile(filepath.Join(srcApp, "AGENTS.md"), []byte("# Guard Rules\n\n- Never bypass review.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcApp, "SKILL.md"), []byte("# Guard Skill\n\nRun checks safely.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.RegisterLocalApp(env.HomeDir, srcApp, runtime.RegisterLocalAppOptions{
		Name: "demo-guard", ConfirmOwner: true, Force: true,
	}); err != nil {
		t.Fatalf("re-register demo-guard: %v", err)
	}

	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	rec := doJSONReq(t, srv.Handler(), http.MethodGet, "/api/v1/projects/"+slug+"/inspector", "", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET inspector failed: %d %s", rec.Code, rec.Body.String())
	}

	var resp struct {
		Apps []map[string]any `json:"apps"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal inspector: %v", err)
	}
	if len(resp.Apps) == 0 {
		t.Fatalf("expected at least one app in inspector")
	}
	app0 := resp.Apps[0]
	if ag, _ := app0["agents_md"].(string); !strings.Contains(ag, "Never bypass review.") {
		t.Fatalf("expected agents_md markdown content in inspector app, got %#v", app0["agents_md"])
	}
	if sk, _ := app0["skill_md"].(string); !strings.Contains(sk, "Run checks safely.") {
		t.Fatalf("expected skill_md markdown content in inspector app, got %#v", app0["skill_md"])
	}
	if ver, _ := app0["version"].(string); strings.TrimSpace(ver) == "" {
		t.Fatalf("expected version metadata in inspector app, got %#v", app0)
	}
}

func registerTestApp(t *testing.T, home string, manifest map[string]any, files map[string]string) {
	t.Helper()
	name, _ := manifest["name"].(string)
	srcDir := filepath.Join(t.TempDir(), name)
	if err := os.MkdirAll(srcDir, 0o700); err != nil {
		t.Fatal(err)
	}
	mb, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(srcDir, "app.json"), mb, 0o600); err != nil {
		t.Fatal(err)
	}
	for rel, content := range files {
		if err := os.WriteFile(filepath.Join(srcDir, rel), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := runtime.RegisterLocalApp(home, srcDir, runtime.RegisterLocalAppOptions{
		Name:         name,
		ConfirmOwner: true,
	}); err != nil {
		t.Fatalf("RegisterLocalApp(%s): %v", name, err)
	}
}

func assertStrictlySorted(t *testing.T, label string, items []string) {
	t.Helper()
	if len(items) < 2 {
		t.Fatalf("%s: expected at least 2 items to verify sorting, got %v", label, items)
	}
	if !slices.IsSorted(items) {
		t.Fatalf("%s not sorted alphabetically: %v", label, items)
	}
	for i := 1; i < len(items); i++ {
		if items[i-1] == items[i] {
			t.Fatalf("%s contains duplicate entry %q: %v", label, items[i], items)
		}
	}
}

func TestStoreCatalogAndGlobalDeterministicSort(t *testing.T) {
	env, _, _, _ := setupTestEnv(t)

	// Register multiple local skills, guards, and harnesses in non-alphabetical order.
	for _, name := range []string{"zeta-app", "alpha-app", "mid-app"} {
		registerTestApp(t, env.HomeDir, map[string]any{
			"schema":      1,
			"api_version": 1,
			"name":        name,
			"version":     "1.0.0",
			"description": "Skill " + name,
			"provides":    []string{"skill"},
			"scopes":      []string{"global"},
		}, map[string]string{
			"SKILL.md": "# " + name + "\n",
		})
	}
	for _, name := range []string{"zeta-guard", "alpha-guard", "mid-guard"} {
		registerTestApp(t, env.HomeDir, map[string]any{
			"schema":      1,
			"api_version": 1,
			"name":        name,
			"version":     "1.0.0",
			"description": "Guard " + name,
			"provides":    []string{"guard"},
			"scopes":      []string{"global"},
			"guard": map[string]any{
				"ask_rules": []map[string]any{
					{"regex": "danger-" + name, "action": "ask", "reason": "confirm", "exec_only": true},
				},
			},
		}, nil)
	}
	for _, name := range []string{"zeta-harness", "alpha-harness", "mid-harness"} {
		registerTestApp(t, env.HomeDir, map[string]any{
			"schema":       1,
			"api_version":  1,
			"name":         name,
			"version":      "1.0.0",
			"description":  "Harness " + name,
			"provides":     []string{"harness"},
			"scopes":       []string{"global"},
			"command":      []string{"true"},
			"capabilities": []string{"global_rules_sync"},
		}, nil)
	}

	globalCfg := map[string]any{
		"version": 4,
		"apps": map[string]any{
			"zeta-app":    map[string]any{"enabled": true},
			"alpha-app":   map[string]any{"enabled": true},
			"mid-app":     map[string]any{"enabled": true},
			"zeta-guard":  map[string]any{"enabled": true},
			"alpha-guard": map[string]any{"enabled": true},
			"mid-guard":   map[string]any{"enabled": true},
		},
	}
	if _, _, err := runtime.SaveHomeConfig(env.HomeDir, globalCfg); err != nil {
		t.Fatalf("SaveHomeConfig: %v", err)
	}

	// Import multiple local presets in non-alphabetical order.
	for _, pname := range []string{"zeta-preset", "alpha-preset", "mid-preset"} {
		pfile := filepath.Join(t.TempDir(), pname+".json")
		if err := os.WriteFile(pfile, []byte(`{"version":4,"apps":{"demo-guard":{"enabled":true}}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := runtime.ImportLocalPreset(env.HomeDir, pfile, pname); err != nil {
			t.Fatalf("ImportLocalPreset(%s): %v", pname, err)
		}
	}

	// Serve a multi-entry official catalog index to expose Go map iteration order bugs.
	officialIdx, err := json.Marshal(map[string]any{
		"schema": 1,
		"apps": map[string]any{
			"zeta-off":  map[string]any{"name": "zeta-off", "version": "1.0.0"},
			"alpha-off": map[string]any{"name": "alpha-off", "version": "1.0.0"},
			"mid-off":   map[string]any{"name": "mid-off", "version": "1.0.0"},
			"beta-off":  map[string]any{"name": "beta-off", "version": "1.0.0"},
			"delta-off": map[string]any{"name": "delta-off", "version": "1.0.0"},
		},
		"presets": map[string]any{
			"zeta-pre":  map[string]any{"version": "1.0.0"},
			"alpha-pre": map[string]any{"version": "1.0.0"},
			"mid-pre":   map[string]any{"version": "1.0.0"},
			"beta-pre":  map[string]any{"version": "1.0.0"},
			"delta-pre": map[string]any{"version": "1.0.0"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	netCfg := runtime.MarketplaceNet{
		OfficialIndexURL: "https://official.example/index.json",
		HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
			if rawURL == "https://official.example/index.json" {
				return officialIdx, nil
			}
			return nil, errors.New("unexpected URL")
		},
	}

	srv := newTestServer(t, env, netCfg)
	h := srv.Handler()

	var baselineCatApps, baselineCatPresets []string
	for iter := 0; iter < 10; iter++ {
		rec := doJSONReq(t, h, http.MethodGet, "/api/v1/store/catalog", "", nil, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("iter %d GET /api/v1/store/catalog failed: %d %s", iter, rec.Code, rec.Body.String())
		}
		var cat struct {
			Apps    []map[string]any `json:"apps"`
			Presets []map[string]any `json:"presets"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &cat); err != nil {
			t.Fatalf("unmarshal catalog: %v", err)
		}

		var allApps, offApps, locApps []string
		for _, a := range cat.Apps {
			name, _ := a["name"].(string)
			src, _ := a["source"].(string)
			allApps = append(allApps, src+":"+name)
			if src == "official" {
				offApps = append(offApps, name)
			} else if src == "local" {
				locApps = append(locApps, name)
			}
		}
		assertStrictlySorted(t, "catalog official apps", offApps)
		assertStrictlySorted(t, "catalog local apps", locApps)

		var allPresets, offPresets, locPresets []string
		for _, p := range cat.Presets {
			ref, _ := p["ref"].(string)
			src, _ := p["source"].(string)
			allPresets = append(allPresets, src+":"+ref)
			if src == "official" {
				offPresets = append(offPresets, ref)
			} else if src == "local" {
				locPresets = append(locPresets, ref)
			}
		}
		assertStrictlySorted(t, "catalog official presets", offPresets)
		assertStrictlySorted(t, "catalog local presets", locPresets)

		if iter == 0 {
			baselineCatApps = allApps
			baselineCatPresets = allPresets
		} else {
			if !slices.Equal(allApps, baselineCatApps) {
				t.Fatalf("iter %d catalog apps order drifted:\ngot:  %v\nwant: %v", iter, allApps, baselineCatApps)
			}
			if !slices.Equal(allPresets, baselineCatPresets) {
				t.Fatalf("iter %d catalog presets order drifted:\ngot:  %v\nwant: %v", iter, allPresets, baselineCatPresets)
			}
		}

		gRec := doJSONReq(t, h, http.MethodGet, "/api/v1/global", "", nil, nil)
		if gRec.Code != http.StatusOK {
			t.Fatalf("iter %d GET /api/v1/global failed: %d %s", iter, gRec.Code, gRec.Body.String())
		}
		var gl struct {
			Apps      []map[string]any `json:"apps"`
			Skills    []string         `json:"skills"`
			Guards    []map[string]any `json:"guards"`
			RulesSync struct {
				Harnesses []map[string]any `json:"harnesses"`
			} `json:"rules_sync"`
		}
		if err := json.Unmarshal(gRec.Body.Bytes(), &gl); err != nil {
			t.Fatalf("unmarshal global: %v", err)
		}

		var appNames, guardNames, harnessNames []string
		for _, a := range gl.Apps {
			n, _ := a["name"].(string)
			appNames = append(appNames, n)
		}
		for _, g := range gl.Guards {
			n, _ := g["app"].(string)
			guardNames = append(guardNames, n)
		}
		for _, hr := range gl.RulesSync.Harnesses {
			n, _ := hr["app"].(string)
			harnessNames = append(harnessNames, n)
		}
		assertStrictlySorted(t, "global apps", appNames)
		assertStrictlySorted(t, "global skills", gl.Skills)
		assertStrictlySorted(t, "global guards", guardNames)
		assertStrictlySorted(t, "global harnesses", harnessNames)
	}
}

func TestGlobalReturnsMetadataForGuardsAndHarnesses(t *testing.T) {
	env, _, _, _ := setupTestEnv(t)

	registerTestApp(t, env.HomeDir, map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        "disabled-guard",
		"version":     "2.1.0",
		"description": "Disabled global guard",
		"provides":    []string{"guard"},
		"scopes":      []string{"global"},
		"guard": map[string]any{
			"ask_rules": []map[string]any{
				{"regex": "danger-cmd", "action": "ask", "reason": "confirm", "exec_only": true},
			},
		},
	}, map[string]string{
		"README.md": "# Disabled Guard\n\nGuard documentation.\n",
		"AGENTS.md": "# Disabled Guard Rules\n\nNever bypass guard.\n",
	})

	registerTestApp(t, env.HomeDir, map[string]any{
		"schema":       1,
		"api_version":  1,
		"name":         "custom-harness",
		"version":      "1.4.0",
		"description":  "Custom rules harness",
		"provides":     []string{"harness"},
		"scopes":       []string{"global"},
		"command":      []string{"true"},
		"capabilities": []string{"global_rules_sync"},
	}, map[string]string{
		"README.md": "# Custom Harness\n\nHarness documentation.\n",
		"AGENTS.md": "# Custom Harness Rules\n\nSync rules safely.\n",
	})

	globalCfg := map[string]any{
		"version": 4,
		"apps": map[string]any{
			"demo-guard":     map[string]any{"enabled": true},
			"disabled-guard": map[string]any{"enabled": false},
		},
	}
	if _, _, err := runtime.SaveHomeConfig(env.HomeDir, globalCfg); err != nil {
		t.Fatalf("SaveHomeConfig: %v", err)
	}

	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	rec := doJSONReq(t, srv.Handler(), http.MethodGet, "/api/v1/global", "", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/global failed: %d %s", rec.Code, rec.Body.String())
	}

	var gl struct {
		Apps []map[string]any `json:"apps"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &gl); err != nil {
		t.Fatalf("unmarshal /api/v1/global: %v", err)
	}

	byName := map[string]map[string]any{}
	for _, a := range gl.Apps {
		if n, _ := a["name"].(string); n != "" {
			byName[n] = a
		}
	}

	wantApps := []struct {
		name      string
		version   string
		desc      string
		readmeSub string
		agentsSub string
	}{
		{
			name:      "disabled-guard",
			version:   "2.1.0",
			desc:      "Disabled global guard",
			readmeSub: "Guard documentation.",
			agentsSub: "Never bypass guard.",
		},
		{
			name:      "custom-harness",
			version:   "1.4.0",
			desc:      "Custom rules harness",
			readmeSub: "Harness documentation.",
			agentsSub: "Sync rules safely.",
		},
	}
	for _, w := range wantApps {
		got, ok := byName[w.name]
		if !ok {
			t.Errorf("expected %q in /api/v1/global apps[], got keys %v", w.name, byName)
			continue
		}
		if ver, _ := got["version"].(string); ver != w.version {
			t.Errorf("%s version = %q, want %q", w.name, ver, w.version)
		}
		if desc, _ := got["description"].(string); desc != w.desc {
			t.Errorf("%s description = %q, want %q", w.name, desc, w.desc)
		}
		for _, omitted := range []string{"readme", "agents_md", "skill_md"} {
			if _, exists := got[omitted]; exists {
				t.Errorf("%s must omit %q from GET /api/v1/global apps[]", w.name, omitted)
			}
		}
		if hr, ok := got["has_readme"].(bool); !ok || !hr {
			t.Errorf("%s has_readme = %#v, want true", w.name, got["has_readme"])
		}
		if ha, ok := got["has_agents_md"].(bool); !ok || !ha {
			t.Errorf("%s has_agents_md = %#v, want true", w.name, got["has_agents_md"])
		}
		if hs, ok := got["has_skill_md"].(bool); !ok || hs {
			t.Errorf("%s has_skill_md = %#v, want false", w.name, got["has_skill_md"])
		}

		docRec := doJSONReq(t, srv.Handler(), http.MethodGet, "/api/v1/apps/"+w.name+"/docs", "", nil, nil)
		if docRec.Code != http.StatusOK {
			t.Errorf("GET /api/v1/apps/%s/docs failed: %d %s", w.name, docRec.Code, docRec.Body.String())
			continue
		}
		var doc map[string]any
		if err := json.Unmarshal(docRec.Body.Bytes(), &doc); err != nil {
			t.Errorf("unmarshal /api/v1/apps/%s/docs: %v", w.name, err)
			continue
		}
		if rm, _ := doc["readme"].(string); !strings.Contains(rm, w.readmeSub) {
			t.Errorf("%s docs readme = %q, want substring %q", w.name, rm, w.readmeSub)
		}
		if ag, _ := doc["agents_md"].(string); !strings.Contains(ag, w.agentsSub) {
			t.Errorf("%s docs agents_md = %q, want substring %q", w.name, ag, w.agentsSub)
		}
	}
}

func TestInspectorRealAppConfigAndDisabledOverridden(t *testing.T) {
	env, proj, slug, _ := setupTestEnv(t)

	registerTestApp(t, env.HomeDir, map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        "extra-reviewer",
		"version":     "1.2.0",
		"description": "Extra reviewer",
		"provides":    []string{"reviewer"},
		"scopes":      []string{"project"},
		"command":     []string{"true"},
	}, nil)

	registerTestApp(t, env.HomeDir, map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        "disabled-hook",
		"version":     "1.0.0",
		"description": "Disabled hook",
		"provides":    []string{"hooks"},
		"scopes":      []string{"project"},
		"command":     []string{"true"},
	}, nil)

	presetSrc := filepath.Join(t.TempDir(), "team-strict.json")
	presetJSON := `{
  "version": 4,
  "apps": {
    "demo-guard": { "enabled": true, "options": { "mode": "preset-default" } },
    "extra-reviewer": { "enabled": true, "options": { "threshold": 2 } },
    "disabled-hook": { "enabled": true }
  }
}`
	if err := os.WriteFile(presetSrc, []byte(presetJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.ImportLocalPreset(env.HomeDir, presetSrc, "team-strict"); err != nil {
		t.Fatalf("ImportLocalPreset: %v", err)
	}

	projCfg := `{
  "version": 4,
  "kind": "repo",
  "repo": "acme/demo",
  "default_branch": "main",
  "presets": [{"app": "local", "name": "team-strict"}],
  "apps": {
    "demo-guard": { "enabled": true, "options": { "mode": "project-override" } },
    "disabled-hook": { "enabled": false }
  }
}`
	if err := os.WriteFile(filepath.Join(proj, ".delivery-gate", "config.json"), []byte(projCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	rec := doJSONReq(t, srv.Handler(), http.MethodGet, "/api/v1/projects/"+slug+"/inspector", "", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET inspector failed: %d %s", rec.Code, rec.Body.String())
	}

	var resp struct {
		Presets []map[string]any `json:"presets"`
		Apps    []map[string]any `json:"apps"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal inspector: %v", err)
	}

	foundPreset := false
	for _, p := range resp.Presets {
		if ref, _ := p["ref"].(string); ref == "local/team-strict" {
			foundPreset = true
		}
	}
	if !foundPreset {
		t.Fatalf("expected presets array to contain local/team-strict, got %#v", resp.Presets)
	}

	byName := map[string]map[string]any{}
	for _, a := range resp.Apps {
		if n, _ := a["name"].(string); n != "" {
			byName[n] = a
		}
	}

	demo, ok := byName["demo-guard"]
	if !ok {
		t.Fatalf("expected demo-guard in inspector apps, got %v", byName)
	}
	if enabled, ok := demo["enabled"].(bool); !ok || !enabled {
		t.Errorf("demo-guard enabled = %#v, want true", demo["enabled"])
	}
	if overridden, ok := demo["overridden"].(bool); !ok || !overridden {
		t.Errorf("demo-guard overridden = %#v, want true", demo["overridden"])
	}
	demoCfg, _ := demo["config"].(map[string]any)
	demoOpts, _ := demoCfg["options"].(map[string]any)
	if mode, _ := demoOpts["mode"].(string); mode != "project-override" {
		t.Errorf("demo-guard config.options.mode = %#v, want %q (full config: %#v)", demoOpts["mode"], "project-override", demo["config"])
	}
	if rawCfg, _ := demo["raw_config"].(map[string]any); len(rawCfg) == 0 {
		t.Errorf("demo-guard raw_config empty or missing: %#v", demo["raw_config"])
	}

	extra, ok := byName["extra-reviewer"]
	if !ok {
		t.Fatalf("expected extra-reviewer in inspector apps, got %v", byName)
	}
	if enabled, ok := extra["enabled"].(bool); !ok || !enabled {
		t.Errorf("extra-reviewer enabled = %#v, want true", extra["enabled"])
	}
	if overridden, ok := extra["overridden"].(bool); !ok || overridden {
		t.Errorf("extra-reviewer overridden = %#v, want false", extra["overridden"])
	}
	extraCfg, _ := extra["config"].(map[string]any)
	extraOpts, _ := extraCfg["options"].(map[string]any)
	if th, _ := extraOpts["threshold"].(float64); th != 2 {
		t.Errorf("extra-reviewer config.options.threshold = %#v, want 2 (full config: %#v)", extraOpts["threshold"], extra["config"])
	}

	disabled, ok := byName["disabled-hook"]
	if !ok {
		t.Fatalf("expected disabled-hook to be included in inspector apps, got %v", byName)
	}
	if enabled, ok := disabled["enabled"].(bool); !ok || enabled {
		t.Errorf("disabled-hook enabled = %#v, want false", disabled["enabled"])
	}
	if overridden, ok := disabled["overridden"].(bool); !ok || !overridden {
		t.Errorf("disabled-hook overridden = %#v, want true", disabled["overridden"])
	}
	disabledCfg, _ := disabled["config"].(map[string]any)
	if cfgEnabled, ok := disabledCfg["enabled"].(bool); !ok || cfgEnabled {
		t.Errorf("disabled-hook config.enabled = %#v, want false", disabled["config"])
	}
}

func TestAppFilesEndpointAndSecurity(t *testing.T) {
	env, _, _, srcApp := setupTestEnv(t)

	binPayload := []byte{0x00, 0x01, 0x02, 0x7f, 'b', 'i', 'n', 0x00}
	if err := os.WriteFile(filepath.Join(srcApp, "payload.bin"), binPayload, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.RegisterLocalApp(env.HomeDir, srcApp, runtime.RegisterLocalAppOptions{
		Name:         "demo-guard",
		ConfirmOwner: true,
		Force:        true,
	}); err != nil {
		t.Fatalf("re-register demo-guard: %v", err)
	}

	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	h := srv.Handler()

	rec := doJSONReq(t, h, http.MethodGet, "/api/v1/apps/demo-guard/files", "", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/apps/demo-guard/files failed: %d %s", rec.Code, rec.Body.String())
	}
	var listResp struct {
		Files []map[string]any `json:"files"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &listResp); err != nil {
		t.Fatalf("unmarshal app files list: %v", err)
	}
	if len(listResp.Files) < 3 {
		t.Fatalf("expected at least 3 files in demo-guard, got %#v", listResp.Files)
	}

	var paths []string
	byPath := map[string]map[string]any{}
	for _, f := range listResp.Files {
		p, _ := f["path"].(string)
		paths = append(paths, p)
		byPath[p] = f
	}
	assertStrictlySorted(t, "app files", paths)

	for _, textFile := range []string{"AGENTS.md", "app.json"} {
		entry, ok := byPath[textFile]
		if !ok {
			t.Errorf("missing %q in app files list: %v", textFile, paths)
			continue
		}
		if bin, ok := entry["binary"].(bool); !ok || bin {
			t.Errorf("%s binary = %#v, want false", textFile, entry["binary"])
		}
		if sum, _ := entry["sha256"].(string); strings.TrimSpace(sum) == "" {
			t.Errorf("%s missing sha256 metadata: %#v", textFile, entry)
		}
	}
	binEntry, ok := byPath["payload.bin"]
	if !ok {
		t.Fatalf("missing payload.bin in app files list: %v", paths)
	}
	if bin, ok := binEntry["binary"].(bool); !ok || !bin {
		t.Errorf("payload.bin binary = %#v, want true", binEntry["binary"])
	}

	readRec := doJSONReq(t, h, http.MethodGet, "/api/v1/apps/demo-guard/files?path=app.json", "", nil, nil)
	if readRec.Code != http.StatusOK {
		t.Fatalf("GET app.json failed: %d %s", readRec.Code, readRec.Body.String())
	}
	var fileResp struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := json.Unmarshal(readRec.Body.Bytes(), &fileResp); err != nil {
		t.Fatalf("unmarshal app.json response: %v", err)
	}
	if fileResp.Path != "app.json" {
		t.Errorf("file response path = %q, want %q", fileResp.Path, "app.json")
	}
	if !strings.Contains(fileResp.Content, `"demo-guard"`) {
		t.Errorf("file response content missing demo-guard manifest: %q", fileResp.Content)
	}

	for _, bad := range []string{"../apps.lock.json", "/etc/passwd", "payload.bin"} {
		badRec := doJSONReq(t, h, http.MethodGet, "/api/v1/apps/demo-guard/files?path="+bad, "", nil, nil)
		if badRec.Code != http.StatusBadRequest {
			t.Errorf("GET ?path=%s status = %d, want 400 (body: %s)", bad, badRec.Code, badRec.Body.String())
		}
	}
}

func TestGitHubURLFromSourceURL(t *testing.T) {
	env, _, _, _ := setupTestEnv(t)

	lockPath := filepath.Join(env.HomeDir, "apps.lock.json")
	rawLock, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read apps.lock.json: %v", err)
	}
	var lockDoc map[string]any
	if err := json.Unmarshal(rawLock, &lockDoc); err != nil {
		t.Fatalf("unmarshal apps.lock.json: %v", err)
	}
	appsMap, _ := lockDoc["apps"].(map[string]any)
	demoEntry, _ := appsMap["demo-guard"].(map[string]any)
	const srcURL = "https://raw.githubusercontent.com/hanzhad/delivery-gate-apps/main/index.json"
	const wantGitHub = "https://github.com/hanzhad/delivery-gate-apps/tree/main/apps/demo-guard"
	demoEntry["source"] = "official"
	demoEntry["source_url"] = srcURL
	updatedLock, err := json.MarshalIndent(lockDoc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(lockPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lockPath, updatedLock, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(lockPath, 0o400); err != nil {
		t.Fatal(err)
	}

	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	h := srv.Handler()

	gRec := doJSONReq(t, h, http.MethodGet, "/api/v1/global", "", nil, nil)
	if gRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/global failed: %d %s", gRec.Code, gRec.Body.String())
	}
	var gl struct {
		Apps []map[string]any `json:"apps"`
	}
	if err := json.Unmarshal(gRec.Body.Bytes(), &gl); err != nil {
		t.Fatalf("unmarshal /api/v1/global: %v", err)
	}
	var gotDemo map[string]any
	for _, a := range gl.Apps {
		if n, _ := a["name"].(string); n == "demo-guard" {
			gotDemo = a
			break
		}
	}
	if gotDemo == nil {
		t.Fatalf("demo-guard missing from /api/v1/global apps")
	}
	if got, _ := gotDemo["source"].(string); got != "official" {
		t.Errorf("/api/v1/global demo-guard source = %q, want %q", got, "official")
	}
	if got, _ := gotDemo["source_url"].(string); got != srcURL {
		t.Errorf("/api/v1/global demo-guard source_url = %q, want %q", got, srcURL)
	}
	if got, _ := gotDemo["github_url"].(string); got != wantGitHub {
		t.Errorf("/api/v1/global demo-guard github_url = %q, want %q", got, wantGitHub)
	}

	fRec := doJSONReq(t, h, http.MethodGet, "/api/v1/apps/demo-guard/files", "", nil, nil)
	if fRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/apps/demo-guard/files failed: %d %s", fRec.Code, fRec.Body.String())
	}
	var filesDoc map[string]any
	if err := json.Unmarshal(fRec.Body.Bytes(), &filesDoc); err != nil {
		t.Fatalf("unmarshal /api/v1/apps/demo-guard/files: %v", err)
	}
	if got, _ := filesDoc["github_url"].(string); got != wantGitHub {
		t.Errorf("/api/v1/apps/demo-guard/files github_url = %q, want %q", got, wantGitHub)
	}
}

func TestAppUsageAndCatalogInstalledFields(t *testing.T) {
	env, proj, slug, _ := setupTestEnv(t)
	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	h := srv.Handler()

	uRec := doJSONReq(t, h, http.MethodGet, "/api/v1/apps/demo-guard/usage", "", nil, nil)
	if uRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/apps/demo-guard/usage failed: %d %s", uRec.Code, uRec.Body.String())
	}
	var usage struct {
		Installed bool             `json:"installed"`
		Global    bool             `json:"global"`
		Projects  []map[string]any `json:"projects"`
	}
	if err := json.Unmarshal(uRec.Body.Bytes(), &usage); err != nil {
		t.Fatalf("unmarshal usage: %v", err)
	}
	if !usage.Installed {
		t.Errorf("usage.installed = false, want true")
	}
	if !usage.Global {
		t.Errorf("usage.global = false, want true")
	}
	foundProj := false
	for _, p := range usage.Projects {
		if s, _ := p["project_slug"].(string); s == slug {
			foundProj = true
			if root, _ := p["project_root"].(string); root != proj {
				t.Errorf("usage project_root = %q, want %q", root, proj)
			}
		}
	}
	if !foundProj {
		t.Errorf("usage.projects missing slug %q: %#v", slug, usage.Projects)
	}

	cRec := doJSONReq(t, h, http.MethodGet, "/api/v1/store/catalog", "", nil, nil)
	if cRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/store/catalog failed: %d %s", cRec.Code, cRec.Body.String())
	}
	var cat struct {
		InstalledApps []string `json:"installed_apps"`
	}
	if err := json.Unmarshal(cRec.Body.Bytes(), &cat); err != nil {
		t.Fatalf("unmarshal catalog: %v", err)
	}
	if !slices.Contains(cat.InstalledApps, "demo-guard") {
		t.Errorf("catalog.installed_apps missing %q: %v", "demo-guard", cat.InstalledApps)
	}

	gRec := doJSONReq(t, h, http.MethodGet, "/api/v1/global", "", nil, nil)
	if gRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/global failed: %d %s", gRec.Code, gRec.Body.String())
	}
	var gl struct {
		InstalledApps []map[string]any `json:"installed_apps"`
	}
	if err := json.Unmarshal(gRec.Body.Bytes(), &gl); err != nil {
		t.Fatalf("unmarshal global: %v", err)
	}
	foundInstalled := false
	for _, a := range gl.InstalledApps {
		if n, _ := a["name"].(string); n == "demo-guard" {
			foundInstalled = true
			break
		}
	}
	if !foundInstalled {
		t.Errorf("global.installed_apps missing %q: %#v", "demo-guard", gl.InstalledApps)
	}
}

func TestProjectAppsAddEndpoint(t *testing.T) {
	env, proj, slug, _ := setupTestEnv(t)

	registerTestApp(t, env.HomeDir, map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        "extra-guard",
		"version":     "1.0.0",
		"description": "Extra guard for add-to-project test",
		"provides":    []string{"guard"},
		"scopes":      []string{"project", "global"},
		"guard": map[string]any{
			"ask_rules": []map[string]any{
				{"regex": "danger-extra", "action": "ask", "reason": "confirm", "exec_only": true},
			},
		},
	}, nil)

	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	h := srv.Handler()

	noOwner := doJSONReq(t, h, http.MethodPost, "/api/v1/projects/"+slug+"/apps/add", srv.Token(), map[string]any{
		"name": "extra-guard",
	}, nil)
	if noOwner.Code != http.StatusForbidden || !strings.Contains(noOwner.Body.String(), "NEEDS_OWNER") {
		t.Fatalf("expected 403 NEEDS_OWNER without confirm_owner, got %d %s", noOwner.Code, noOwner.Body.String())
	}

	okRec := doJSONReq(t, h, http.MethodPost, "/api/v1/projects/"+slug+"/apps/add", srv.Token(), map[string]any{
		"name":          "extra-guard",
		"confirm_owner": true,
	}, nil)
	if okRec.Code != http.StatusOK {
		t.Fatalf("POST /api/v1/projects/%s/apps/add failed: %d %s", slug, okRec.Code, okRec.Body.String())
	}

	rawCfg, err := os.ReadFile(filepath.Join(proj, ".delivery-gate", "config.json"))
	if err != nil {
		t.Fatalf("read project config.json: %v", err)
	}
	var cfgDoc map[string]any
	if err := json.Unmarshal(rawCfg, &cfgDoc); err != nil {
		t.Fatalf("unmarshal project config.json: %v", err)
	}
	appsMap, _ := cfgDoc["apps"].(map[string]any)
	extraEntry, ok := appsMap["extra-guard"].(map[string]any)
	if !ok {
		t.Fatalf("project config.json missing apps.extra-guard: %#v", appsMap)
	}
	if enabled, ok := extraEntry["enabled"].(bool); !ok || !enabled {
		t.Errorf("project config.json apps.extra-guard.enabled = %#v, want true", extraEntry["enabled"])
	}
}

func TestRunUIStaticDirFlag(t *testing.T) {
	env, _, _, _ := setupTestEnv(t)

	t.Run("missing path returns error", func(t *testing.T) {
		missingDir := filepath.Join(t.TempDir(), "missing")
		var stdoutBuf, stderrBuf bytes.Buffer
		cliCtx := &runtime.CLIContext{
			Env:    env,
			Net:    runtime.MarketplaceNet{Offline: true},
			Stdout: &stdoutBuf,
			Stderr: &stderrBuf,
		}

		code := RunUI(context.Background(), cliCtx, []string{"--static-dir", missingDir})
		if code == 0 {
			t.Fatalf("RunUI with missing --static-dir returned 0, want non-zero")
		}
		stderr := stderrBuf.String()
		if strings.TrimSpace(stderr) == "" {
			t.Fatalf("expected error message on stderr for missing --static-dir, got empty stderr")
		}
		if strings.Contains(stderr, "flag provided but not defined") {
			t.Fatalf("expected --static-dir flag to be recognized, got flag parse error: %q", stderr)
		}
	})

	t.Run("regular file returns error", func(t *testing.T) {
		filePath := filepath.Join(t.TempDir(), "not-a-dir.html")
		if err := os.WriteFile(filePath, []byte("<html></html>"), 0o600); err != nil {
			t.Fatal(err)
		}
		var stdoutBuf, stderrBuf bytes.Buffer
		cliCtx := &runtime.CLIContext{
			Env:    env,
			Net:    runtime.MarketplaceNet{Offline: true},
			Stdout: &stdoutBuf,
			Stderr: &stderrBuf,
		}

		code := RunUI(context.Background(), cliCtx, []string{"--static-dir", filePath})
		if code == 0 {
			t.Fatalf("RunUI with file --static-dir returned 0, want non-zero")
		}
		stderr := stderrBuf.String()
		if strings.TrimSpace(stderr) == "" {
			t.Fatalf("expected error message on stderr for file --static-dir, got empty stderr")
		}
		if strings.Contains(stderr, "flag provided but not defined") {
			t.Fatalf("expected --static-dir flag to be recognized, got flag parse error: %q", stderr)
		}
	})

	t.Run("serves directory and reflects live edits", func(t *testing.T) {
		dir := t.TempDir()
		indexPath := filepath.Join(dir, "index.html")
		const initialBody = "<!doctype html><html><body>initial-ui-v1</body></html>"
		const updatedBody = "<!doctype html><html><body>updated-ui-v2</body></html>"
		if err := os.WriteFile(indexPath, []byte(initialBody), 0o600); err != nil {
			t.Fatal(err)
		}

		stdoutR, stdoutW := io.Pipe()
		var stderrBuf bytes.Buffer
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		cliCtx := &runtime.CLIContext{
			Env:    env,
			Net:    runtime.MarketplaceNet{Offline: true},
			Stdout: stdoutW,
			Stderr: &stderrBuf,
		}

		exitCh := make(chan int, 1)
		go func() {
			code := RunUI(ctx, cliCtx, []string{"--host", "127.0.0.1", "--port", "0", "--static-dir", dir})
			_ = stdoutW.Close()
			exitCh <- code
		}()

		lineCh := make(chan string, 1)
		go func() {
			sc := bufio.NewScanner(stdoutR)
			if sc.Scan() {
				lineCh <- sc.Text()
			}
			_, _ = io.Copy(io.Discard, stdoutR)
			close(lineCh)
		}()

		var baseURL string
		select {
		case line, ok := <-lineCh:
			if !ok {
				code := <-exitCh
				t.Fatalf("RunUI exited early (code=%d) before printing listen URL; stderr=%q", code, stderrBuf.String())
			}
			const prefix = "delivery-gate ui listening on "
			if !strings.HasPrefix(line, prefix) {
				t.Fatalf("unexpected stdout line %q, want prefix %q", line, prefix)
			}
			baseURL = strings.TrimSpace(strings.TrimPrefix(line, prefix))
			if !strings.HasPrefix(baseURL, "http://127.0.0.1:") {
				t.Fatalf("unexpected listen URL %q, want http://127.0.0.1:<port>/", baseURL)
			}
		case <-time.After(5 * time.Second):
			cancel()
			t.Fatalf("timed out waiting for RunUI listen URL")
		}

		client := &http.Client{Timeout: 5 * time.Second}
		getIndex := func() (string, http.Header) {
			t.Helper()
			resp, err := client.Get(baseURL)
			if err != nil {
				t.Fatalf("GET %s failed: %v", baseURL, err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatalf("read body from %s: %v", baseURL, err)
			}
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("GET %s status = %d, want 200 (body: %q)", baseURL, resp.StatusCode, string(body))
			}
			return string(body), resp.Header
		}

		body1, hdr1 := getIndex()
		if body1 != initialBody {
			t.Fatalf("initial index.html = %q, want %q", body1, initialBody)
		}
		if got := hdr1.Get("Content-Security-Policy"); got != StrictCSP {
			t.Errorf("Content-Security-Policy = %q, want %q", got, StrictCSP)
		}
		if got := hdr1.Get("Cache-Control"); got != "no-store" {
			t.Errorf("Cache-Control = %q, want %q", got, "no-store")
		}

		if err := os.WriteFile(indexPath, []byte(updatedBody), 0o600); err != nil {
			t.Fatal(err)
		}

		body2, _ := getIndex()
		if body2 != updatedBody {
			t.Fatalf("updated index.html = %q, want %q", body2, updatedBody)
		}

		cancel()
		select {
		case code := <-exitCh:
			if code != 0 {
				t.Fatalf("RunUI exit code = %d, want 0 (stderr=%q)", code, stderrBuf.String())
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("timed out waiting for RunUI to exit after context cancel")
		}
	})
}

func TestProjectBrokenPresetReturns200ConfigError(t *testing.T) {
	env, proj, slug, _ := setupTestEnv(t)

	brokenCfg := `{
  "version": 4,
  "kind": "repo",
  "repo": "acme/demo",
  "default_branch": "main",
  "presets": [{"app": "missing-provider", "name": "missing-preset"}],
  "apps": {
    "demo-guard": { "enabled": true }
  }
}`
	if err := os.WriteFile(filepath.Join(proj, ".delivery-gate", "config.json"), []byte(brokenCfg), 0o600); err != nil {
		t.Fatal(err)
	}

	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	h := srv.Handler()

	cfgRec := doJSONReq(t, h, http.MethodGet, "/api/v1/projects/"+slug+"/config", "", nil, nil)
	if cfgRec.Code != http.StatusOK {
		t.Fatalf("GET /config with broken preset status = %d, want 200 (body: %s)", cfgRec.Code, cfgRec.Body.String())
	}
	var cfgResp map[string]any
	if err := json.Unmarshal(cfgRec.Body.Bytes(), &cfgResp); err != nil {
		t.Fatalf("unmarshal /config response: %v", err)
	}
	if ok, _ := cfgResp["ok"].(bool); !ok {
		t.Errorf("/config ok = %#v, want true", cfgResp["ok"])
	}
	rawMap, _ := cfgResp["raw"].(map[string]any)
	if rawMap == nil {
		t.Errorf("/config raw = %#v, want non-nil raw config map", cfgResp["raw"])
	} else if repo, _ := rawMap["repo"].(string); repo != "acme/demo" {
		t.Errorf("/config raw.repo = %q, want %q", repo, "acme/demo")
	}
	if cfgResp["resolved"] != nil {
		t.Errorf("/config resolved = %#v, want nil", cfgResp["resolved"])
	}
	if cfgResp["provenance"] != nil {
		t.Errorf("/config provenance = %#v, want nil", cfgResp["provenance"])
	}
	if cfgErr, _ := cfgResp["config_error"].(string); strings.TrimSpace(cfgErr) == "" {
		t.Errorf("/config config_error = %#v, want non-empty string", cfgResp["config_error"])
	}

	insRec := doJSONReq(t, h, http.MethodGet, "/api/v1/projects/"+slug+"/inspector", "", nil, nil)
	if insRec.Code != http.StatusOK {
		t.Fatalf("GET /inspector with broken preset status = %d, want 200 (body: %s)", insRec.Code, insRec.Body.String())
	}
	var insResp struct {
		OK          bool           `json:"ok"`
		ConfigError string         `json:"config_error"`
		Roles       map[string]any `json:"roles"`
		Presets     []any          `json:"presets"`
		Apps        []any          `json:"apps"`
		Rules       []any          `json:"rules"`
		Skills      []any          `json:"skills"`
		EnvStatus   []any          `json:"env_status"`
	}
	if err := json.Unmarshal(insRec.Body.Bytes(), &insResp); err != nil {
		t.Fatalf("unmarshal /inspector response: %v", err)
	}
	if !insResp.OK {
		t.Errorf("/inspector ok = false, want true")
	}
	if strings.TrimSpace(insResp.ConfigError) == "" {
		t.Errorf("/inspector config_error = %q, want non-empty string", insResp.ConfigError)
	}
	if insResp.Roles == nil || len(insResp.Roles) != 0 {
		t.Errorf("/inspector roles = %#v, want empty map", insResp.Roles)
	}
	if insResp.Presets == nil || len(insResp.Presets) != 0 {
		t.Errorf("/inspector presets = %#v, want empty slice", insResp.Presets)
	}
	if insResp.Apps == nil || len(insResp.Apps) != 0 {
		t.Errorf("/inspector apps = %#v, want empty slice", insResp.Apps)
	}
	if insResp.Rules == nil || len(insResp.Rules) != 0 {
		t.Errorf("/inspector rules = %#v, want empty slice", insResp.Rules)
	}
	if insResp.Skills == nil || len(insResp.Skills) != 0 {
		t.Errorf("/inspector skills = %#v, want empty slice", insResp.Skills)
	}
	if insResp.EnvStatus == nil || len(insResp.EnvStatus) != 0 {
		t.Errorf("/inspector env_status = %#v, want empty slice", insResp.EnvStatus)
	}
}

func TestStoreCatalogAndUpdatesIncludeGitHubURL(t *testing.T) {
	env, _, _, _ := setupTestEnv(t)

	presetSrc := filepath.Join(t.TempDir(), "starter.json")
	if err := os.WriteFile(presetSrc, []byte(`{"version":4,"apps":{"demo-guard":{"enabled":true}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.ImportLocalPreset(env.HomeDir, presetSrc, "starter"); err != nil {
		t.Fatalf("ImportLocalPreset: %v", err)
	}

	const officialIndexURL = "https://raw.githubusercontent.com/hanzhad/delivery-gate-apps/main/index.json"
	const wantDemoAppGitHub = "https://github.com/hanzhad/delivery-gate-apps/tree/main/apps/demo-guard"
	const wantStarterPresetGitHub = "https://github.com/hanzhad/delivery-gate-apps/tree/main/presets/starter"
	const wantCatalogAppGitHub = "https://github.com/hanzhad/delivery-gate-apps/tree/main/apps/catalog-app"
	const wantCatalogPresetGitHub = "https://github.com/hanzhad/delivery-gate-apps/tree/main/presets/strict"

	lockPath := filepath.Join(env.HomeDir, "apps.lock.json")
	rawLock, err := os.ReadFile(lockPath)
	if err != nil {
		t.Fatalf("read apps.lock.json: %v", err)
	}
	var lockDoc map[string]any
	if err := json.Unmarshal(rawLock, &lockDoc); err != nil {
		t.Fatalf("unmarshal apps.lock.json: %v", err)
	}
	appsMap, _ := lockDoc["apps"].(map[string]any)
	demoEntry, _ := appsMap["demo-guard"].(map[string]any)
	demoEntry["source"] = "official"
	demoEntry["source_url"] = officialIndexURL
	presetsMap, _ := lockDoc["presets"].(map[string]any)
	starterEntry, _ := presetsMap["local/starter"].(map[string]any)
	starterEntry["source_url"] = officialIndexURL
	updatedLock, err := json.MarshalIndent(lockDoc, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(lockPath, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lockPath, updatedLock, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(lockPath, 0o400); err != nil {
		t.Fatal(err)
	}

	officialIdx, err := json.Marshal(map[string]any{
		"schema": 1,
		"apps": map[string]any{
			"catalog-app": map[string]any{"name": "catalog-app", "version": "1.0.0"},
		},
		"presets": map[string]any{
			"strict": map[string]any{"version": "1.0.0"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	netCfg := runtime.MarketplaceNet{
		OfficialIndexURL: officialIndexURL,
		HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
			if rawURL == officialIndexURL {
				return officialIdx, nil
			}
			return nil, errors.New("unexpected URL: " + rawURL)
		},
	}

	srv := newTestServer(t, env, netCfg)
	h := srv.Handler()

	catRec := doJSONReq(t, h, http.MethodGet, "/api/v1/store/catalog", "", nil, nil)
	if catRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/store/catalog failed: %d %s", catRec.Code, catRec.Body.String())
	}
	var cat struct {
		Apps    []map[string]any `json:"apps"`
		Presets []map[string]any `json:"presets"`
	}
	if err := json.Unmarshal(catRec.Body.Bytes(), &cat); err != nil {
		t.Fatalf("unmarshal /api/v1/store/catalog: %v", err)
	}
	var foundCatApp, foundCatPreset bool
	for _, a := range cat.Apps {
		if name, _ := a["name"].(string); name == "catalog-app" {
			foundCatApp = true
			if got, _ := a["github_url"].(string); got != wantCatalogAppGitHub {
				t.Errorf("/api/v1/store/catalog app github_url = %q, want %q", got, wantCatalogAppGitHub)
			}
		}
	}
	if !foundCatApp {
		t.Fatalf("catalog-app missing from /api/v1/store/catalog apps: %#v", cat.Apps)
	}
	for _, p := range cat.Presets {
		if ref, _ := p["ref"].(string); ref == "official/strict" {
			foundCatPreset = true
			if got, _ := p["github_url"].(string); got != wantCatalogPresetGitHub {
				t.Errorf("/api/v1/store/catalog preset github_url = %q, want %q", got, wantCatalogPresetGitHub)
			}
		}
	}
	if !foundCatPreset {
		t.Fatalf("official/strict missing from /api/v1/store/catalog presets: %#v", cat.Presets)
	}

	upRec := doJSONReq(t, h, http.MethodGet, "/api/v1/updates", "", nil, nil)
	if upRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/updates failed: %d %s", upRec.Code, upRec.Body.String())
	}
	var up struct {
		Apps    []map[string]any `json:"apps"`
		Presets []map[string]any `json:"presets"`
	}
	if err := json.Unmarshal(upRec.Body.Bytes(), &up); err != nil {
		t.Fatalf("unmarshal /api/v1/updates: %v", err)
	}
	var foundUpApp, foundUpPreset bool
	for _, a := range up.Apps {
		if name, _ := a["name"].(string); name == "demo-guard" {
			foundUpApp = true
			if got, _ := a["github_url"].(string); got != wantDemoAppGitHub {
				t.Errorf("/api/v1/updates app github_url = %q, want %q", got, wantDemoAppGitHub)
			}
		}
	}
	if !foundUpApp {
		t.Fatalf("demo-guard missing from /api/v1/updates apps: %#v", up.Apps)
	}
	for _, p := range up.Presets {
		if ref, _ := p["ref"].(string); ref == "local/starter" {
			foundUpPreset = true
			if got, _ := p["source_url"].(string); got != officialIndexURL {
				t.Errorf("/api/v1/updates preset source_url = %q, want %q", got, officialIndexURL)
			}
			if got, _ := p["github_url"].(string); got != wantStarterPresetGitHub {
				t.Errorf("/api/v1/updates preset github_url = %q, want %q", got, wantStarterPresetGitHub)
			}
		}
	}
	if !foundUpPreset {
		t.Fatalf("local/starter missing from /api/v1/updates presets: %#v", up.Presets)
	}
}
