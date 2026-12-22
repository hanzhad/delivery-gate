package server

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/hanzhad/delivery-gate/internal/core"
	"github.com/hanzhad/delivery-gate/internal/runtime"
)

func setupAliasedPresetProject(t *testing.T, initialProjCfg string) (runtime.RuntimeEnv, string, string) {
	t.Helper()
	env, proj, slug, _ := setupTestEnv(t)
	fBase := t.TempDir()

	registerGlobalGuardApp(t, fBase, env.HomeDir, "demo-forge", map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        "demo-forge",
		"version":     "1.0.0",
		"provides":    []string{"forge"},
		"command":     []string{"true"},
		"scopes":      []string{"project"},
	})
	registerGlobalGuardApp(t, fBase, env.HomeDir, "demo-tracker", map[string]any{
		"schema":      1,
		"api_version": 1,
		"name":        "demo-tracker",
		"version":     "1.0.0",
		"provides":    []string{"tracker"},
		"command":     []string{"true"},
		"scopes":      []string{"project"},
	})

	presetSrc := filepath.Join(fBase, "aliased-preset.json")
	presetJSON := `{
  "version": 4,
  "apps": {
    "demo-forge": { "enabled": true },
    "tracker": { "app": "demo-tracker", "enabled": true }
  }
}`
	if err := os.WriteFile(presetSrc, []byte(presetJSON), 0o600); err != nil {
		t.Fatalf("write preset file: %v", err)
	}
	if _, err := runtime.ImportLocalPreset(env.HomeDir, presetSrc, "aliased-preset"); err != nil {
		t.Fatalf("ImportLocalPreset failed: %v", err)
	}

	if err := os.WriteFile(filepath.Join(proj, ".delivery-gate", "config.json"), []byte(initialProjCfg), 0o600); err != nil {
		t.Fatalf("write project config: %v", err)
	}
	return env, proj, slug
}

func inspectorAppEnabled(t *testing.T, h http.Handler, slug, appName string) bool {
	t.Helper()
	rec := doJSONReq(t, h, http.MethodGet, "/api/v1/projects/"+slug+"/inspector", "", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /inspector failed: %d %s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Apps []map[string]any `json:"apps"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal /inspector response: %v", err)
	}
	for _, a := range resp.Apps {
		if name, _ := a["name"].(string); name == appName {
			enabled, ok := a["enabled"].(bool)
			if !ok {
				t.Fatalf("inspector app %q missing boolean enabled field: %+v", appName, a)
			}
			return enabled
		}
	}
	t.Fatalf("inspector apps missing %q; got=%+v", appName, resp.Apps)
	return false
}

func TestProjectAppToggleAliasedPresetInstance(t *testing.T) {
	initialCfg := `{
  "version": 4,
  "kind": "repo",
  "repo": "acme/demo",
  "default_branch": "main",
  "presets": [{"app": "local", "name": "aliased-preset"}]
}`
	env, proj, slug := setupAliasedPresetProject(t, initialCfg)
	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	h := srv.Handler()
	validHeaders := map[string]string{
		"Origin":         "http://127.0.0.1:8080",
		"Sec-Fetch-Site": "same-origin",
	}
	endpoint := "/api/v1/projects/" + slug + "/apps/demo-tracker/toggle"

	// Toggle aliased preset app OFF.
	rec := doJSONReq(t, h, http.MethodPost, endpoint, srv.Token(), map[string]any{
		"enabled":       false,
		"confirm_owner": true,
	}, validHeaders)
	if rec.Code != http.StatusOK {
		t.Fatalf("toggle demo-tracker off failed: %d %s", rec.Code, rec.Body.String())
	}

	diskCfg, err := core.ReadConfigJSON(filepath.Join(proj, ".delivery-gate", "config.json"), "CONFIG_ERROR")
	if err != nil {
		t.Fatalf("ReadConfigJSON project config: %v", err)
	}
	appsMap, _ := diskCfg["apps"].(map[string]any)
	if _, hasPhantom := appsMap["demo-tracker"]; hasPhantom {
		t.Fatalf("project config must not create phantom apps[\"demo-tracker\"] key; got apps=%+v", appsMap)
	}
	trackerEntry, _ := appsMap["tracker"].(map[string]any)
	if got, ok := trackerEntry["enabled"].(bool); !ok || got {
		t.Fatalf("project config apps.tracker.enabled = %v (ok=%v), want false; apps=%+v", got, ok, appsMap)
	}
	if got := inspectorAppEnabled(t, h, slug, "demo-tracker"); got {
		t.Fatalf("GET /inspector reported demo-tracker enabled = true after disable, want false")
	}

	// Toggle aliased preset app back ON.
	rec = doJSONReq(t, h, http.MethodPost, endpoint, srv.Token(), map[string]any{
		"enabled":       true,
		"confirm_owner": true,
	}, validHeaders)
	if rec.Code != http.StatusOK {
		t.Fatalf("toggle demo-tracker on failed: %d %s", rec.Code, rec.Body.String())
	}

	diskCfg, err = core.ReadConfigJSON(filepath.Join(proj, ".delivery-gate", "config.json"), "CONFIG_ERROR")
	if err != nil {
		t.Fatalf("ReadConfigJSON project config after re-enable: %v", err)
	}
	appsMap, _ = diskCfg["apps"].(map[string]any)
	if _, hasPhantom := appsMap["demo-tracker"]; hasPhantom {
		t.Fatalf("project config must not contain phantom apps[\"demo-tracker\"] after re-enable; got apps=%+v", appsMap)
	}
	trackerEntry, _ = appsMap["tracker"].(map[string]any)
	if got, ok := trackerEntry["enabled"].(bool); !ok || !got {
		t.Fatalf("project config apps.tracker.enabled = %v (ok=%v), want true; apps=%+v", got, ok, appsMap)
	}
	if got := inspectorAppEnabled(t, h, slug, "demo-tracker"); !got {
		t.Fatalf("GET /inspector reported demo-tracker enabled = false after re-enable, want true")
	}
}

func TestProjectAppToggleAliasedCleansStalePhantomEntry(t *testing.T) {
	initialCfg := `{
  "version": 4,
  "kind": "repo",
  "repo": "acme/demo",
  "default_branch": "main",
  "presets": [{"app": "local", "name": "aliased-preset"}],
  "apps": {
    "demo-tracker": { "enabled": false }
  }
}`
	env, proj, slug := setupAliasedPresetProject(t, initialCfg)
	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	h := srv.Handler()
	validHeaders := map[string]string{
		"Origin":         "http://127.0.0.1:8080",
		"Sec-Fetch-Site": "same-origin",
	}
	endpoint := "/api/v1/projects/" + slug + "/apps/demo-tracker/toggle"

	// Toggling demo-tracker off must remove stale phantom "demo-tracker" and set apps.tracker.enabled = false.
	rec := doJSONReq(t, h, http.MethodPost, endpoint, srv.Token(), map[string]any{
		"enabled":       false,
		"confirm_owner": true,
	}, validHeaders)
	if rec.Code != http.StatusOK {
		t.Fatalf("toggle demo-tracker off with stale phantom failed: %d %s", rec.Code, rec.Body.String())
	}

	diskCfg, err := core.ReadConfigJSON(filepath.Join(proj, ".delivery-gate", "config.json"), "CONFIG_ERROR")
	if err != nil {
		t.Fatalf("ReadConfigJSON project config: %v", err)
	}
	appsMap, _ := diskCfg["apps"].(map[string]any)
	if _, hasPhantom := appsMap["demo-tracker"]; hasPhantom {
		t.Fatalf("stale phantom apps[\"demo-tracker\"] was not removed; got apps=%+v", appsMap)
	}
	trackerEntry, _ := appsMap["tracker"].(map[string]any)
	if got, ok := trackerEntry["enabled"].(bool); !ok || got {
		t.Fatalf("project config apps.tracker.enabled = %v (ok=%v), want false; apps=%+v", got, ok, appsMap)
	}
	if got := inspectorAppEnabled(t, h, slug, "demo-tracker"); got {
		t.Fatalf("GET /inspector reported demo-tracker enabled = true after disable, want false")
	}
}
