package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/hanzhad/delivery-gate/internal/runtime"
)

func registerSkillAndPreset(t *testing.T, homeDir string) {
	t.Helper()
	skillDir := filepath.Join(t.TempDir(), "skill-app-src")
	if err := os.MkdirAll(skillDir, 0o700); err != nil {
		t.Fatal(err)
	}
	mf, err := json.MarshalIndent(map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        "skill-app",
		"version":     "1.0.0",
		"provides":    []string{"skill"},
		"scopes":      []string{"project", "global"},
	}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillDir, "app.json"), mf, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte("# Skill App\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.RegisterLocalApp(homeDir, skillDir, runtime.RegisterLocalAppOptions{
		Name:         "skill-app",
		ConfirmOwner: true,
	}); err != nil {
		t.Fatalf("RegisterLocalApp(skill-app): %v", err)
	}

	presetSrc := filepath.Join(t.TempDir(), "starter.json")
	presetJSON := `{"version":4,"apps":{"demo-guard":{"enabled":true},"skill-app":{"enabled":true}}}`
	if err := os.WriteFile(presetSrc, []byte(presetJSON), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := runtime.ImportLocalPreset(homeDir, presetSrc, "starter"); err != nil {
		t.Fatalf("ImportLocalPreset(starter): %v", err)
	}
}

func readMapJSON(t *testing.T, path string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("unmarshal %s: %v", path, err)
	}
	return m
}

func findInstalledApp(apps []any, name string) map[string]any {
	for _, item := range apps {
		m, _ := item.(map[string]any)
		if m["name"] == name {
			return m
		}
	}
	return nil
}

func toStringSlice(v any) []string {
	arr, _ := v.([]any)
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func TestAppUsageIndexSkipsDisabledBindings(t *testing.T) {
	env, projDir, projSlug, _ := setupTestEnv(t)
	registerSkillAndPreset(t, env.HomeDir)

	// Enable preset globally, but disable skill-app.
	globalCfg := map[string]any{
		"version": 4,
		"presets": []any{map[string]any{"app": "local", "name": "starter"}},
		"apps": map[string]any{
			"skill-app": map[string]any{"enabled": false},
		},
	}
	if _, _, err := runtime.SaveHomeConfig(env.HomeDir, globalCfg); err != nil {
		t.Fatalf("SaveHomeConfig: %v", err)
	}

	// Disable demo-guard in project config.
	projCfgBytes, _ := json.MarshalIndent(map[string]any{
		"version":        4,
		"kind":           "repo",
		"repo":           "acme/demo",
		"default_branch": "main",
		"apps": map[string]any{
			"demo-guard": map[string]any{"enabled": false},
		},
	}, "", "  ")
	if err := os.WriteFile(filepath.Join(projDir, ".delivery-gate", "config.json"), projCfgBytes, 0o600); err != nil {
		t.Fatal(err)
	}

	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	h := srv.Handler()

	// GET /api/v1/global must report used_in_global=false for disabled skill-app and true for demo-guard.
	gRec := doJSONReq(t, h, http.MethodGet, "/api/v1/global", "", nil, nil)
	if gRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/global failed: %d %s", gRec.Code, gRec.Body.String())
	}
	var gPayload map[string]any
	if err := json.Unmarshal(gRec.Body.Bytes(), &gPayload); err != nil {
		t.Fatal(err)
	}
	installedApps, _ := gPayload["installed_apps"].([]any)
	skillEntry := findInstalledApp(installedApps, "skill-app")
	if skillEntry == nil {
		t.Fatalf("skill-app missing from installed_apps: %#v", installedApps)
	}
	if used, _ := skillEntry["used_in_global"].(bool); used {
		t.Errorf("skill-app used_in_global = true, want false when disabled")
	}
	guardEntry := findInstalledApp(installedApps, "demo-guard")
	if guardEntry == nil {
		t.Fatalf("demo-guard missing from installed_apps: %#v", installedApps)
	}
	if used, _ := guardEntry["used_in_global"].(bool); !used {
		t.Errorf("demo-guard used_in_global = false, want true when enabled via preset")
	}

	// GET /api/v1/apps/skill-app/usage must report global=false.
	uSkillRec := doJSONReq(t, h, http.MethodGet, "/api/v1/apps/skill-app/usage", "", nil, nil)
	if uSkillRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/apps/skill-app/usage failed: %d %s", uSkillRec.Code, uSkillRec.Body.String())
	}
	var uSkill map[string]any
	if err := json.Unmarshal(uSkillRec.Body.Bytes(), &uSkill); err != nil {
		t.Fatal(err)
	}
	if g, _ := uSkill["global"].(bool); g {
		t.Errorf("GET /api/v1/apps/skill-app/usage global = true, want false")
	}

	// GET /api/v1/apps/demo-guard/usage must omit disabled project from projects.
	uGuardRec := doJSONReq(t, h, http.MethodGet, "/api/v1/apps/demo-guard/usage", "", nil, nil)
	if uGuardRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/apps/demo-guard/usage failed: %d %s", uGuardRec.Code, uGuardRec.Body.String())
	}
	var uGuard map[string]any
	if err := json.Unmarshal(uGuardRec.Body.Bytes(), &uGuard); err != nil {
		t.Fatal(err)
	}
	projs, _ := uGuard["projects"].([]any)
	for _, p := range projs {
		pm, _ := p.(map[string]any)
		if pm["project_slug"] == projSlug {
			t.Errorf("demo-guard usage still lists disabled project %q: %#v", projSlug, projs)
		}
	}
}

func TestGlobalAppRemoveDirectAndPreset(t *testing.T) {
	t.Run("direct and aliased entries deleted", func(t *testing.T) {
		env, _, _, _ := setupTestEnv(t)
		registerSkillAndPreset(t, env.HomeDir)

		globalCfg := map[string]any{
			"version": 4,
			"apps": map[string]any{
				"demo-guard":  map[string]any{"enabled": true},
				"skill-app":   map[string]any{"enabled": true},
				"skill-alias": map[string]any{"app": "skill-app", "enabled": true},
			},
		}
		if _, _, err := runtime.SaveHomeConfig(env.HomeDir, globalCfg); err != nil {
			t.Fatalf("SaveHomeConfig: %v", err)
		}

		srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
		h := srv.Handler()

		rec := doJSONReq(t, h, http.MethodPost, "/api/v1/global/apps/skill-app/remove", srv.Token(), map[string]any{
			"confirm_owner": true,
		}, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /api/v1/global/apps/skill-app/remove failed: %d %s", rec.Code, rec.Body.String())
		}
		var payload map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
			t.Fatal(err)
		}
		if ok, _ := payload["ok"].(bool); !ok {
			t.Errorf("ok = %#v, want true", payload["ok"])
		}
		if app, _ := payload["app"].(string); app != "skill-app" {
			t.Errorf("app = %q, want skill-app", app)
		}
		if dfp, _ := payload["disabled_from_preset"].(bool); dfp {
			t.Errorf("disabled_from_preset = true, want false")
		}
		if payload["config"] == nil {
			t.Errorf("expected config in response: %#v", payload)
		}

		raw := readMapJSON(t, filepath.Join(env.HomeDir, "config.json"))
		gApps, _ := raw["apps"].(map[string]any)
		if _, ok := gApps["skill-app"]; ok {
			t.Errorf("global apps still contains skill-app: %#v", gApps)
		}
		if _, ok := gApps["skill-alias"]; ok {
			t.Errorf("global apps still contains skill-alias: %#v", gApps)
		}
		if _, ok := gApps["demo-guard"]; !ok {
			t.Errorf("global apps lost demo-guard: %#v", gApps)
		}

		gRec := doJSONReq(t, h, http.MethodGet, "/api/v1/global", "", nil, nil)
		if gRec.Code != http.StatusOK {
			t.Fatalf("GET /api/v1/global failed: %d %s", gRec.Code, gRec.Body.String())
		}
		var gPayload map[string]any
		if err := json.Unmarshal(gRec.Body.Bytes(), &gPayload); err != nil {
			t.Fatal(err)
		}
		if slices.Contains(toStringSlice(gPayload["skills"]), "skill-app") {
			t.Errorf("GET /api/v1/global skills still contains skill-app: %#v", gPayload["skills"])
		}
		installedApps, _ := gPayload["installed_apps"].([]any)
		skillEntry := findInstalledApp(installedApps, "skill-app")
		if skillEntry == nil || skillEntry["used_in_global"] == true {
			t.Errorf("expected skill-app used_in_global=false, got %#v", skillEntry)
		}
	})

	t.Run("preset-provided app disabled", func(t *testing.T) {
		env, _, _, _ := setupTestEnv(t)
		registerSkillAndPreset(t, env.HomeDir)

		globalCfg := map[string]any{
			"version": 4,
			"presets": []any{map[string]any{"app": "local", "name": "starter"}},
		}
		if _, _, err := runtime.SaveHomeConfig(env.HomeDir, globalCfg); err != nil {
			t.Fatalf("SaveHomeConfig: %v", err)
		}

		srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
		h := srv.Handler()

		rec := doJSONReq(t, h, http.MethodPost, "/api/v1/global/apps/skill-app/remove", srv.Token(), map[string]any{
			"confirm_owner": true,
		}, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST /api/v1/global/apps/skill-app/remove failed: %d %s", rec.Code, rec.Body.String())
		}
		var payload map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
			t.Fatal(err)
		}
		if ok, _ := payload["ok"].(bool); !ok {
			t.Errorf("ok = %#v, want true", payload["ok"])
		}
		if app, _ := payload["app"].(string); app != "skill-app" {
			t.Errorf("app = %q, want skill-app", app)
		}
		if dfp, _ := payload["disabled_from_preset"].(bool); !dfp {
			t.Errorf("disabled_from_preset = false, want true")
		}
		if payload["config"] == nil {
			t.Errorf("expected config in response: %#v", payload)
		}

		raw := readMapJSON(t, filepath.Join(env.HomeDir, "config.json"))
		gApps, _ := raw["apps"].(map[string]any)
		skillBind, _ := gApps["skill-app"].(map[string]any)
		if en, ok := skillBind["enabled"].(bool); !ok || en {
			t.Errorf("expected apps.skill-app.enabled=false, got %#v", gApps["skill-app"])
		}

		gRec := doJSONReq(t, h, http.MethodGet, "/api/v1/global", "", nil, nil)
		if gRec.Code != http.StatusOK {
			t.Fatalf("GET /api/v1/global failed: %d %s", gRec.Code, gRec.Body.String())
		}
		var gPayload map[string]any
		if err := json.Unmarshal(gRec.Body.Bytes(), &gPayload); err != nil {
			t.Fatal(err)
		}
		if slices.Contains(toStringSlice(gPayload["skills"]), "skill-app") {
			t.Errorf("GET /api/v1/global skills still contains skill-app: %#v", gPayload["skills"])
		}
		installedApps, _ := gPayload["installed_apps"].([]any)
		skillEntry := findInstalledApp(installedApps, "skill-app")
		if skillEntry == nil || skillEntry["used_in_global"] == true {
			t.Errorf("expected skill-app used_in_global=false, got %#v", skillEntry)
		}
	})
}

func TestProjectAppRemoveDirectAndPreset(t *testing.T) {
	t.Run("direct and aliased entries deleted", func(t *testing.T) {
		env, projDir, projSlug, _ := setupTestEnv(t)
		registerSkillAndPreset(t, env.HomeDir)

		projCfgPath := filepath.Join(projDir, ".delivery-gate", "config.json")
		projBytes, _ := json.MarshalIndent(map[string]any{
			"version":        4,
			"kind":           "repo",
			"repo":           "acme/demo",
			"default_branch": "main",
			"apps": map[string]any{
				"demo-guard":  map[string]any{"enabled": true},
				"skill-app":   map[string]any{"enabled": true},
				"skill-alias": map[string]any{"app": "skill-app", "enabled": true},
			},
		}, "", "  ")
		if err := os.WriteFile(projCfgPath, projBytes, 0o600); err != nil {
			t.Fatal(err)
		}

		srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
		h := srv.Handler()

		path := "/api/v1/projects/" + projSlug + "/apps/skill-app/remove"
		rec := doJSONReq(t, h, http.MethodPost, path, srv.Token(), map[string]any{
			"confirm_owner": true,
		}, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST %s failed: %d %s", path, rec.Code, rec.Body.String())
		}
		var payload map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
			t.Fatal(err)
		}
		if ok, _ := payload["ok"].(bool); !ok {
			t.Errorf("ok = %#v, want true", payload["ok"])
		}
		if app, _ := payload["app"].(string); app != "skill-app" {
			t.Errorf("app = %q, want skill-app", app)
		}
		if dfp, _ := payload["disabled_from_preset"].(bool); dfp {
			t.Errorf("disabled_from_preset = true, want false")
		}
		if payload["resolved"] == nil {
			t.Errorf("expected resolved in response: %#v", payload)
		}

		raw := readMapJSON(t, projCfgPath)
		pApps, _ := raw["apps"].(map[string]any)
		if _, ok := pApps["skill-app"]; ok {
			t.Errorf("project apps still contains skill-app: %#v", pApps)
		}
		if _, ok := pApps["skill-alias"]; ok {
			t.Errorf("project apps still contains skill-alias: %#v", pApps)
		}
		if _, ok := pApps["demo-guard"]; !ok {
			t.Errorf("project apps lost demo-guard: %#v", pApps)
		}
	})

	t.Run("preset-provided app disabled", func(t *testing.T) {
		env, projDir, projSlug, _ := setupTestEnv(t)
		registerSkillAndPreset(t, env.HomeDir)

		projCfgPath := filepath.Join(projDir, ".delivery-gate", "config.json")
		projBytes, _ := json.MarshalIndent(map[string]any{
			"version":        4,
			"kind":           "repo",
			"repo":           "acme/demo",
			"default_branch": "main",
			"presets":        []any{map[string]any{"app": "local", "name": "starter"}},
		}, "", "  ")
		if err := os.WriteFile(projCfgPath, projBytes, 0o600); err != nil {
			t.Fatal(err)
		}

		srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
		h := srv.Handler()

		path := "/api/v1/projects/" + projSlug + "/apps/skill-app/remove"
		rec := doJSONReq(t, h, http.MethodPost, path, srv.Token(), map[string]any{
			"confirm_owner": true,
		}, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("POST %s failed: %d %s", path, rec.Code, rec.Body.String())
		}
		var payload map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
			t.Fatal(err)
		}
		if ok, _ := payload["ok"].(bool); !ok {
			t.Errorf("ok = %#v, want true", payload["ok"])
		}
		if app, _ := payload["app"].(string); app != "skill-app" {
			t.Errorf("app = %q, want skill-app", app)
		}
		if dfp, _ := payload["disabled_from_preset"].(bool); !dfp {
			t.Errorf("disabled_from_preset = false, want true")
		}
		if payload["resolved"] == nil {
			t.Errorf("expected resolved in response: %#v", payload)
		}

		raw := readMapJSON(t, projCfgPath)
		pApps, _ := raw["apps"].(map[string]any)
		skillBind, _ := pApps["skill-app"].(map[string]any)
		if en, ok := skillBind["enabled"].(bool); !ok || en {
			t.Errorf("expected apps.skill-app.enabled=false, got %#v", pApps["skill-app"])
		}
	})
}
