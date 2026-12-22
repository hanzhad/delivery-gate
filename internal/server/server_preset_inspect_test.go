package server

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hanzhad/delivery-gate/internal/runtime"
)

func installOfficialDirPreset(t *testing.T, homeDir, prov, name, version string, presetJSON, agentsMD []byte) string {
	t.Helper()
	ref := prov + "/" + name
	presetDir := filepath.Join(homeDir, "presets", prov, name)
	if err := os.MkdirAll(presetDir, 0o700); err != nil {
		t.Fatalf("mkdir preset dir: %v", err)
	}
	presetPath := filepath.Join(presetDir, "preset.json")
	if err := os.WriteFile(presetPath, presetJSON, 0o444); err != nil {
		t.Fatalf("write preset.json: %v", err)
	}
	presetSHA := sha256Hex(presetJSON)
	files := map[string]any{
		"preset.json": presetSHA,
	}
	if len(agentsMD) > 0 {
		agentsPath := filepath.Join(presetDir, "AGENTS.md")
		if err := os.WriteFile(agentsPath, agentsMD, 0o444); err != nil {
			t.Fatalf("write AGENTS.md: %v", err)
		}
		files["AGENTS.md"] = sha256Hex(agentsMD)
	}
	rel := "presets/" + prov + "/" + name + "/preset.json"
	if _, err := runtime.UpdateAppsLock(homeDir, func(d map[string]any) error {
		presets, ok := d["presets"].(map[string]any)
		if !ok {
			presets = map[string]any{}
			d["presets"] = presets
		}
		presets[ref] = map[string]any{
			"version":      version,
			"source":       prov,
			"path":         rel,
			"sha256":       presetSHA,
			"installed_at": "2026-01-01T00:00:00Z",
			"files":        files,
		}
		return nil
	}); err != nil {
		t.Fatalf("UpdateAppsLock: %v", err)
	}
	lock, err := runtime.ReadAppsLock(homeDir)
	if err != nil {
		t.Fatalf("ReadAppsLock: %v", err)
	}
	if _, err := runtime.VerifyInstalledPreset(homeDir, prov, name, lock, nil); err != nil {
		t.Fatalf("VerifyInstalledPreset(%s): %v", ref, err)
	}
	return ref
}

func mapKeysOrAppNames(raw any) []string {
	var out []string
	switch v := raw.(type) {
	case map[string]any:
		for k := range v {
			out = append(out, k)
		}
	case []any:
		for _, item := range v {
			switch e := item.(type) {
			case string:
				out = append(out, e)
			case map[string]any:
				if name, ok := e["name"].(string); ok && name != "" {
					out = append(out, name)
				} else if app, ok := e["app"].(string); ok && app != "" {
					out = append(out, app)
				}
			}
		}
	}
	return out
}

func TestPresetInspectInstalledDirPreset(t *testing.T) {
	env, proj, projSlug, _ := setupTestEnv(t)

	presetJSON := []byte(`{
  "version": 4,
  "presets": ["official/base-preset"],
  "apps": {
    "demo-guard": { "enabled": true }
  }
}
`)
	agentsMD := []byte("# Demo Preset Rules\n\nAlways verify before merge.\n")
	installOfficialDirPreset(t, env.HomeDir, "official", "demo-preset", "1.0.0", presetJSON, agentsMD)

	projCfg := `{
  "version": 4,
  "kind": "repo",
  "repo": "acme/demo",
  "default_branch": "main",
  "presets": ["official/demo-preset"],
  "apps": {
    "demo-guard": { "enabled": true }
  }
}`
	if err := os.WriteFile(filepath.Join(proj, ".delivery-gate", "config.json"), []byte(projCfg), 0o600); err != nil {
		t.Fatalf("write project config: %v", err)
	}

	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	rec := doJSONReq(t, srv.Handler(), http.MethodGet, "/api/v1/presets/inspect?ref=official/demo-preset&source=official", "", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/presets/inspect failed: status=%d body=%s", rec.Code, rec.Body.String())
	}

	resp := decodeJSONMap(t, rec.Body.Bytes())
	if installed, _ := resp["installed"].(bool); !installed {
		t.Fatalf("expected installed=true, got %#v", resp["installed"])
	}
	cfgMap, _ := resp["config"].(map[string]any)
	if cfgMap == nil {
		t.Fatalf("expected parsed config object, got %#v", resp["config"])
	}
	if ver, _ := cfgMap["version"].(float64); ver != 4 {
		t.Fatalf("expected config.version=4, got %#v", cfgMap["version"])
	}
	if ag, _ := resp["agents_md"].(string); !strings.Contains(ag, "Always verify before merge.") {
		t.Fatalf("expected non-empty agents_md content, got %#v", resp["agents_md"])
	}
	presetsList, _ := resp["presets"].([]any)
	if len(presetsList) == 0 {
		t.Fatalf("expected populated presets list, got %#v", resp["presets"])
	}
	appNames := mapKeysOrAppNames(resp["apps"])
	if !slices.Contains(appNames, "demo-guard") {
		t.Fatalf("expected apps to include demo-guard, got %#v", resp["apps"])
	}
	usedRaw, _ := resp["used_in_projects"].([]any)
	usedSlugs := make([]string, 0, len(usedRaw))
	for _, item := range usedRaw {
		if s, ok := item.(string); ok {
			usedSlugs = append(usedSlugs, s)
		}
	}
	if !slices.Contains(usedSlugs, projSlug) {
		t.Fatalf("expected used_in_projects to contain %q, got %#v", projSlug, resp["used_in_projects"])
	}
}

func TestPresetInspectRemoteUninstalledPreset(t *testing.T) {
	presetJSON := []byte(`{
  "version": 4,
  "apps": {
    "off-app": { "enabled": true }
  }
}
`)
	presetSHA := sha256Hex(presetJSON)

	cases := []struct {
		name      string
		presetURL string
		indexJSON string
	}{
		{
			name:      "dir_layout",
			presetURL: "https://official.example/presets/remote-preset/preset.json",
			indexJSON: `{
  "schema": 1,
  "apps": {},
  "presets": {
    "remote-preset": {
      "version": "1.2.0",
      "url": "presets/remote-preset/preset.json",
      "sha256": "` + presetSHA + `"
    }
  }
}`,
		},
		{
			name:      "flat_fallback",
			presetURL: "https://official.example/presets/remote-preset.json",
			indexJSON: `{
  "schema": 1,
  "apps": {},
  "presets": {
    "remote-preset": {
      "version": "1.0.0",
      "url": "presets/remote-preset.json",
      "sha256": "` + presetSHA + `"
    }
  }
}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env, _, _, _ := setupTestEnv(t)
			netCfg := runtime.MarketplaceNet{
				OfficialIndexURL: "https://official.example/index.json",
				HTTPGet: func(rawURL string, _ time.Duration) ([]byte, error) {
					switch rawURL {
					case "https://official.example/index.json":
						return []byte(tc.indexJSON), nil
					case tc.presetURL:
						return presetJSON, nil
					default:
						return nil, errors.New("not found: " + rawURL)
					}
				},
			}
			srv := newTestServer(t, env, netCfg)
			rec := doJSONReq(t, srv.Handler(), http.MethodGet, "/api/v1/presets/inspect?ref=official/remote-preset&source=official", "", nil, nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET /api/v1/presets/inspect failed: status=%d body=%s", rec.Code, rec.Body.String())
			}
			resp := decodeJSONMap(t, rec.Body.Bytes())
			if installed, _ := resp["installed"].(bool); installed {
				t.Fatalf("expected installed=false for remote preset, got %#v", resp["installed"])
			}
			cfgMap, _ := resp["config"].(map[string]any)
			if cfgMap == nil {
				t.Fatalf("expected parsed config object, got %#v", resp["config"])
			}
			if ver, _ := cfgMap["version"].(float64); ver != 4 {
				t.Fatalf("expected config.version=4, got %#v", cfgMap["version"])
			}
			appNames := mapKeysOrAppNames(resp["apps"])
			if !slices.Contains(appNames, "off-app") {
				t.Fatalf("expected apps to include off-app, got %#v", resp["apps"])
			}
		})
	}
}

func TestPresetInspectInvalidRef(t *testing.T) {
	env, _, _, _ := setupTestEnv(t)
	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	h := srv.Handler()

	cases := []struct {
		name string
		path string
	}{
		{name: "missing", path: "/api/v1/presets/inspect"},
		{name: "empty", path: "/api/v1/presets/inspect?ref="},
		{name: "no_slash", path: "/api/v1/presets/inspect?ref=demo-preset"},
		{name: "traversal_segment", path: "/api/v1/presets/inspect?ref=official/../escape"},
		{name: "traversal_prefix", path: "/api/v1/presets/inspect?ref=../demo-preset"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := doJSONReq(t, h, http.MethodGet, tc.path, "", nil, nil)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("expected HTTP 400 for %s, got %d body=%s", tc.path, rec.Code, rec.Body.String())
			}
			resp := decodeJSONMap(t, rec.Body.Bytes())
			if code, _ := resp["code"].(string); code != "INVALID_ARGS" {
				t.Fatalf("expected code=INVALID_ARGS for %s, got %#v", tc.path, resp)
			}
		})
	}
}

func TestGlobalIncludesInstalledPresets(t *testing.T) {
	env, _, _, _ := setupTestEnv(t)

	presetJSON := []byte(`{"version":4,"apps":{"demo-guard":{"enabled":true}}}`)
	agentsMD := []byte("# Demo Preset\n")
	installOfficialDirPreset(t, env.HomeDir, "official", "demo-preset", "1.0.0", presetJSON, agentsMD)

	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	rec := doJSONReq(t, srv.Handler(), http.MethodGet, "/api/v1/global", "", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/global failed: status=%d body=%s", rec.Code, rec.Body.String())
	}

	resp := decodeJSONMap(t, rec.Body.Bytes())
	rawPresets, ok := resp["installed_presets"].([]any)
	if !ok {
		t.Fatalf("expected installed_presets array in GET /api/v1/global, got %#v", resp["installed_presets"])
	}
	found := false
	for _, item := range rawPresets {
		entry, _ := item.(map[string]any)
		if ref, _ := entry["ref"].(string); ref == "official/demo-preset" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("expected installed_presets to contain ref=%q, got %#v", "official/demo-preset", rawPresets)
	}
}
