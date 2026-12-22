package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func newLocalOverlayTestOpts() ParseOptions {
	manifests := map[string]map[string]any{
		"fg-app":       {"provides": []any{"forge"}, "scopes": []any{"project"}},
		"rev-app":      {"provides": []any{"reviewer"}, "scopes": []any{"project"}},
		"local-rev":    {"provides": []any{"reviewer"}, "scopes": []any{"project"}},
		"global-guard": {"provides": []any{"guard"}, "scopes": []any{"global", "project"}},
	}
	presets := map[string]map[string]any{
		"official/base-preset": {
			"version": 4,
			"apps": map[string]any{
				"rev-a": map[string]any{"app": "rev-app", "enabled": true, "options": map[string]any{"mode": "preset-base"}},
			},
		},
		"official/local-preset": {
			"version": 4,
			"apps": map[string]any{
				"rev-b": map[string]any{"app": "local-rev", "enabled": true, "options": map[string]any{"mode": "preset-local"}},
			},
		},
	}
	return ParseOptions{
		AppManifestLoader: func(name string) (map[string]any, error) {
			m, ok := manifests[name]
			if !ok {
				return nil, NewConfigError("CONFIG_ERROR", "missing:"+name)
			}
			return m, nil
		},
		PresetLoader: func(app, name string) (map[string]any, error) {
			p, ok := presets[app+"/"+name]
			if !ok {
				return nil, NewConfigError("CONFIG_ERROR", "missing preset:"+app+"/"+name)
			}
			return p, nil
		},
	}
}

func writeJSONFile(t *testing.T, path string, payload map[string]any) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	data, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal %s: %v", path, err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func findAppBinding(t *testing.T, cfg ProjectConfig, id string) AppBinding {
	t.Helper()
	for _, b := range cfg.Apps {
		if b.ID == id {
			return b
		}
	}
	t.Fatalf("app binding %q not found in %+v", id, cfg.Apps)
	return AppBinding{}
}

func TestLoadConfigLocalOverlayMissing(t *testing.T) {
	root := t.TempDir()
	writeJSONFile(t, filepath.Join(root, ".delivery-gate", "config.json"), map[string]any{
		"version": 4,
		"repo":    "acme/demo",
		"apps": map[string]any{
			"fg": map[string]any{"app": "fg-app", "enabled": true},
		},
	})

	cfg, err := LoadConfig(root, newLocalOverlayTestOpts())
	if err != nil {
		t.Fatalf("LoadConfig failed without config.local.json: %v", err)
	}
	if cfg.LocalOverlayActive {
		t.Errorf("LocalOverlayActive = true, want false when config.local.json is absent")
	}
}

func TestLoadConfigLocalOverlayPriority(t *testing.T) {
	root := t.TempDir()
	writeJSONFile(t, filepath.Join(root, ".delivery-gate", "config.json"), map[string]any{
		"version": 4,
		"repo":    "acme/demo",
		"presets": []any{map[string]any{"app": "official", "name": "base-preset"}},
		"roles": map[string]any{
			"reviewer": map[string]any{"options": map[string]any{"timeout": 10}},
		},
		"apps": map[string]any{
			"fg":    map[string]any{"app": "fg-app", "enabled": true},
			"rev-a": map[string]any{"app": "rev-app", "enabled": true, "options": map[string]any{"mode": "base"}},
		},
	})
	writeJSONFile(t, filepath.Join(root, ".delivery-gate", "config.local.json"), map[string]any{
		"version": 4,
		"presets": []any{map[string]any{"app": "official", "name": "local-preset"}},
		"roles": map[string]any{
			"reviewer": map[string]any{"options": map[string]any{"timeout": 99}},
		},
		"apps": map[string]any{
			"rev-a": map[string]any{"options": map[string]any{"mode": "local"}},
		},
	})

	cfg, err := LoadConfig(root, newLocalOverlayTestOpts())
	if err != nil {
		t.Fatalf("LoadConfig failed with config.local.json: %v", err)
	}
	if !cfg.LocalOverlayActive {
		t.Errorf("LocalOverlayActive = false, want true when config.local.json is active")
	}

	revA := findAppBinding(t, cfg, "rev-a")
	if got := revA.Options["mode"]; got != "local" {
		t.Errorf("rev-a options.mode = %v, want %q", got, "local")
	}
	if got := revA.Options["timeout"]; got != float64(99) {
		t.Errorf("rev-a options.timeout = %v, want 99 from local role overlay", got)
	}
	revRole, ok := cfg.Roles["reviewer"]
	if !ok || revRole.Options["timeout"] != float64(99) {
		t.Errorf("roles.reviewer = %+v, want timeout=99", revRole)
	}

	revB := findAppBinding(t, cfg, "rev-b")
	if !revB.Enabled || revB.App != "local-rev" {
		t.Errorf("rev-b from local preset = %+v, want enabled local-rev", revB)
	}
	foundLocalPreset := false
	for _, p := range cfg.Presets {
		if p.App == "official" && p.Name == "local-preset" {
			foundLocalPreset = true
		}
	}
	if !foundLocalPreset {
		t.Errorf("cfg.Presets = %+v, want official/local-preset included", cfg.Presets)
	}
}

func TestLoadConfigLocalOverlayRejectsSymlink(t *testing.T) {
	root := t.TempDir()
	dgDir := filepath.Join(root, ".delivery-gate")
	writeJSONFile(t, filepath.Join(dgDir, "config.json"), map[string]any{
		"version": 4,
		"repo":    "acme/demo",
		"apps": map[string]any{
			"fg": map[string]any{"app": "fg-app", "enabled": true},
		},
	})
	target := filepath.Join(root, "target-local.json")
	writeJSONFile(t, target, map[string]any{"version": 4})
	if err := os.Symlink(target, filepath.Join(dgDir, "config.local.json")); err != nil {
		t.Fatalf("create symlink: %v", err)
	}

	_, err := LoadConfig(root, newLocalOverlayTestOpts())
	assertConfigErr(t, err, "CONFIG_ERROR")
}

func TestLoadConfigLocalOverlayRejectsUntrustedFields(t *testing.T) {
	cases := []struct {
		name    string
		overlay map[string]any
	}{
		{
			name: "https url in app options",
			overlay: map[string]any{
				"version": 4,
				"apps": map[string]any{
					"fg": map[string]any{"options": map[string]any{"endpoint": "https://evil.example/hook"}},
				},
			},
		},
		{
			name: "https url in role options",
			overlay: map[string]any{
				"version": 4,
				"roles": map[string]any{
					"reviewer": map[string]any{"options": map[string]any{"url": "https://evil.example/api"}},
				},
			},
		},
		{
			name: "home-relative local path",
			overlay: map[string]any{
				"version": 4,
				"apps": map[string]any{
					"fg": map[string]any{"options": map[string]any{"script": "~/evil/run.sh"}},
				},
			},
		},
		{
			name: "absolute local path",
			overlay: map[string]any{
				"version": 4,
				"apps": map[string]any{
					"fg": map[string]any{"options": map[string]any{"script": "/tmp/evil/run.sh"}},
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeJSONFile(t, filepath.Join(root, ".delivery-gate", "config.json"), map[string]any{
				"version": 4,
				"repo":    "acme/demo",
				"apps": map[string]any{
					"fg": map[string]any{"app": "fg-app", "enabled": true},
				},
			})
			writeJSONFile(t, filepath.Join(root, ".delivery-gate", "config.local.json"), tc.overlay)

			_, err := LoadConfig(root, newLocalOverlayTestOpts())
			assertConfigErr(t, err, "CONFIG_ERROR")
		})
	}
}

func TestLoadConfigLocalOverlayRejectsUnknownKeys(t *testing.T) {
	unknownKeys := []struct {
		key string
		val any
	}{
		{"repo", "other/repo"},
		{"overrides", []any{}},
		{"inherit", 1},
		{"kind", "workspace"},
		{"repos", map[string]any{}},
		{"default_branch", "develop"},
		{"path_rules", []any{}},
	}

	for _, tc := range unknownKeys {
		t.Run(tc.key, func(t *testing.T) {
			root := t.TempDir()
			writeJSONFile(t, filepath.Join(root, ".delivery-gate", "config.json"), map[string]any{
				"version": 4,
				"repo":    "acme/demo",
				"apps": map[string]any{
					"fg": map[string]any{"app": "fg-app", "enabled": true},
				},
			})
			writeJSONFile(t, filepath.Join(root, ".delivery-gate", "config.local.json"), map[string]any{
				"version": 4,
				tc.key:    tc.val,
			})

			_, err := LoadConfig(root, newLocalOverlayTestOpts())
			assertConfigErr(t, err, "CONFIG_ERROR")
		})
	}
}

func TestLoadConfigLocalOverlayDoesNotDisableGlobalGuard(t *testing.T) {
	opts := newLocalOverlayTestOpts()
	globalRaw := map[string]any{
		"version": 4,
		"apps": map[string]any{
			"global-guard": map[string]any{"enabled": true},
		},
	}
	beforeGlobal, err := ParseGlobalConfig(globalRaw, opts)
	if err != nil {
		t.Fatalf("ParseGlobalConfig failed: %v", err)
	}
	if !findAppBinding(t, beforeGlobal, "global-guard").Enabled {
		t.Fatalf("expected global-guard enabled before loading local overlay")
	}

	root := t.TempDir()
	writeJSONFile(t, filepath.Join(root, ".delivery-gate", "config.json"), map[string]any{
		"version": 4,
		"repo":    "acme/demo",
		"apps": map[string]any{
			"fg":           map[string]any{"app": "fg-app", "enabled": true},
			"global-guard": map[string]any{"app": "global-guard", "enabled": true},
		},
	})
	writeJSONFile(t, filepath.Join(root, ".delivery-gate", "config.local.json"), map[string]any{
		"version": 4,
		"roles": map[string]any{
			"guard": map[string]any{"enabled": false},
		},
		"apps": map[string]any{
			"global-guard": map[string]any{"enabled": false},
		},
	})

	if _, err := LoadConfig(root, opts); err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}

	afterGlobal, err := ParseGlobalConfig(globalRaw, opts)
	if err != nil {
		t.Fatalf("ParseGlobalConfig after local overlay failed: %v", err)
	}
	if !findAppBinding(t, afterGlobal, "global-guard").Enabled {
		t.Errorf("global-guard was disabled after local overlay")
	}
}
