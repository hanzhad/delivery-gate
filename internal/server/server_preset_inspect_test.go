package server

import (
	"encoding/json"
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

func installDirPresetFixture(t *testing.T, home, provider, name string, presetBytes, agentsBytes []byte) {
	t.Helper()
	dir := filepath.Join(home, "presets", provider, name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir preset dir: %v", err)
	}
	presetPath := filepath.Join(dir, "preset.json")
	if err := os.WriteFile(presetPath, presetBytes, 0o600); err != nil {
		t.Fatalf("write preset.json: %v", err)
	}
	filesMap := map[string]any{
		"preset.json": sha256Hex(presetBytes),
	}
	if len(agentsBytes) > 0 {
		agentsPath := filepath.Join(dir, "AGENTS.md")
		if err := os.WriteFile(agentsPath, agentsBytes, 0o600); err != nil {
			t.Fatalf("write AGENTS.md: %v", err)
		}
		filesMap["AGENTS.md"] = sha256Hex(agentsBytes)
	}
	key := provider + "/" + name
	relPath := "presets/" + provider + "/" + name + "/preset.json"
	if _, err := runtime.UpdateAppsLock(home, func(lock map[string]any) error {
		presets, ok := lock["presets"].(map[string]any)
		if !ok || presets == nil {
			presets = map[string]any{}
			lock["presets"] = presets
		}
		presets[key] = map[string]any{
			"source":  provider,
			"version": "1.0.0",
			"path":    relPath,
			"sha256":  sha256Hex(presetBytes),
			"files":   filesMap,
		}
		return nil
	}); err != nil {
		t.Fatalf("UpdateAppsLock preset %s: %v", key, err)
	}
	if _, err := runtime.VerifyInstalledPreset(home, provider, name, nil, nil); err != nil {
		t.Fatalf("VerifyInstalledPreset(%s) failed: %v", key, err)
	}
}

func TestPresetInspectInstalledDirPreset(t *testing.T) {
	env, proj, projSlug, _ := setupTestEnv(t)

	presetCfg := map[string]any{
		"version": 4,
		"presets": []string{"official/base-preset"},
		"apps": map[string]any{
			"demo-guard": map[string]any{"enabled": true},
		},
	}
	presetBytes, err := json.MarshalIndent(presetCfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	agentsBytes := []byte("# Demo Preset Rules\nFollow strict checks.\n")
	installDirPresetFixture(t, env.HomeDir, "official", "demo-preset", presetBytes, agentsBytes)

	// Reference official/demo-preset from the test project config.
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
		t.Fatal(err)
	}

	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	h := srv.Handler()

	rec := doJSONReq(t, h, http.MethodGet, "/api/v1/presets/inspect?ref=official/demo-preset&source=official", "", nil, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/presets/inspect failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	resp := decodeJSONMap(t, rec.Body.Bytes())
	if installed, _ := resp["installed"].(bool); !installed {
		t.Fatalf("expected installed=true, got %+v", resp)
	}
	cfg, _ := resp["config"].(map[string]any)
	if cfg == nil {
		t.Fatalf("expected config object matching preset.json, got %+v", resp)
	}
	if v, _ := cfg["version"].(float64); int(v) != 4 {
		t.Fatalf("expected config.version=4, got %+v", cfg)
	}
	if agentsMD, _ := resp["agents_md"].(string); !strings.Contains(agentsMD, "Demo Preset Rules") {
		t.Fatalf("expected non-empty agents_md with preset rules, got %q", agentsMD)
	}
	presets, _ := resp["presets"].([]any)
	if len(presets) == 0 {
		t.Fatalf("expected populated presets array, got %+v", resp)
	}
	apps, _ := resp["apps"].([]any)
	if len(apps) == 0 {
		t.Fatalf("expected populated apps array, got %+v", resp)
	}
	foundDemoGuard := false
	for _, item := range apps {
		entry, _ := item.(map[string]any)
		if entry != nil && entry["name"] == "demo-guard" {
			foundDemoGuard = true
		}
	}
	if !foundDemoGuard {
		t.Fatalf("expected demo-guard metadata in apps array, got %+v", apps)
	}

	rawUsed, _ := resp["used_in_projects"].([]any)
	used := make([]string, 0, len(rawUsed))
	for _, item := range rawUsed {
		if s, ok := item.(string); ok {
			used = append(used, s)
		}
	}
	if !slices.Contains(used, projSlug) {
		t.Fatalf("expected used_in_projects to contain %q, got %+v", projSlug, rawUsed)
	}
}

func TestPresetInspectRemoteUninstalledPreset(t *testing.T) {
	officialIdx, _ := json.Marshal(map[string]any{
		"apps": map[string]any{
			"off-app": map[string]any{
				"version":  "1.2.0",
				"provides": []string{"reviewer"},
				"summary":  "Official reviewer app",
			},
		},
		"presets": map[string]any{
			"remote-preset": map[string]any{
				"version": "1.0.0",
				"summary": "Remote preset",
			},
		},
	})
	remotePresetJSON, _ := json.Marshal(map[string]any{
		"version": 4,
		"presets": []string{"official/starter"},
		"apps": map[string]any{
			"off-app": map[string]any{"enabled": true},
		},
	})

	cases := []struct {
		name      string
		presetURL string
		agentsURL string
	}{
		{
			name:      "directory layout",
			presetURL: "https://official.example/presets/remote-preset/preset.json",
			agentsURL: "https://official.example/presets/remote-preset/AGENTS.md",
		},
		{
			name:      "flat fallback layout",
			presetURL: "https://official.example/presets/remote-preset.json",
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
						return officialIdx, nil
					case tc.presetURL:
						return remotePresetJSON, nil
					case tc.agentsURL:
						if tc.agentsURL != "" {
							return []byte("# Remote Preset Rules\n"), nil
						}
						return nil, errors.New("not found")
					default:
						return nil, errors.New("not found: " + rawURL)
					}
				},
			}
			srv := newTestServer(t, env, netCfg)
			h := srv.Handler()

			rec := doJSONReq(t, h, http.MethodGet, "/api/v1/presets/inspect?ref=official/remote-preset&source=official", "", nil, nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET /api/v1/presets/inspect failed: status=%d body=%s", rec.Code, rec.Body.String())
			}
			resp := decodeJSONMap(t, rec.Body.Bytes())
			if installed, exists := resp["installed"].(bool); !exists || installed {
				t.Fatalf("expected installed=false, got %+v", resp)
			}
			cfg, _ := resp["config"].(map[string]any)
			if cfg == nil {
				t.Fatalf("expected parsed config object, got %+v", resp)
			}
			if v, _ := cfg["version"].(float64); int(v) != 4 {
				t.Fatalf("expected config.version=4, got %+v", cfg)
			}
			apps, _ := resp["apps"].([]any)
			if len(apps) == 0 {
				t.Fatalf("expected populated apps array, got %+v", resp)
			}
			foundOffApp := false
			for _, item := range apps {
				entry, _ := item.(map[string]any)
				if entry != nil && entry["name"] == "off-app" {
					foundOffApp = true
				}
			}
			if !foundOffApp {
				t.Fatalf("expected off-app in apps array, got %+v", apps)
			}
		})
	}
}

func TestPresetInspectInvalidRef(t *testing.T) {
	env, _, _, _ := setupTestEnv(t)
	srv := newTestServer(t, env, runtime.MarketplaceNet{Offline: true})
	h := srv.Handler()

	for _, rawQuery := range []string{
		"",
		"?ref=",
		"?ref=no-slash",
		"?ref=../bad",
		"?ref=official/../bad",
	} {
		t.Run("query="+rawQuery, func(t *testing.T) {
			rec := doJSONReq(t, h, http.MethodGet, "/api/v1/presets/inspect"+rawQuery, "", nil, nil)
			if rec.Code != http.StatusBadRequest {
				t.Fatalf("expected 400 INVALID_ARGS for %q, got status=%d body=%s", rawQuery, rec.Code, rec.Body.String())
			}
			resp := decodeJSONMap(t, rec.Body.Bytes())
			if resp["code"] != "INVALID_ARGS" {
				t.Fatalf("expected code=INVALID_ARGS for %q, got %+v", rawQuery, resp)
			}
		})
	}
}
