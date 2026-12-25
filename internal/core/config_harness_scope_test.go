package core

import (
	"errors"
	"slices"
	"testing"
)

func TestValidateManifestAllowsHarnessRole(t *testing.T) {
	mf, err := validateManifest("sample-harness", map[string]any{
		"provides": []any{"harness"},
		"scopes":   []any{"global"},
	})
	if err != nil {
		t.Fatalf("validateManifest rejected harness role: %v", err)
	}
	if !slices.Contains(mf.provides, "harness") {
		t.Fatalf("mf.provides = %v, want to contain %q", mf.provides, "harness")
	}
}

func TestParseConfigHarnessScope(t *testing.T) {
	manifests := map[string]map[string]any{
		"fg": {
			"provides": []any{"forge"},
			"scopes":   []any{"project"},
		},
		"harness-global": {
			"provides": []any{"harness"},
			"scopes":   []any{"global"},
		},
		"harness-both": {
			"provides": []any{"harness"},
			"scopes":   []any{"global", "project"},
		},
		"harness-project": {
			"provides": []any{"harness"},
			"scopes":   []any{"project"},
		},
	}
	presets := map[string]map[string]any{
		"official/with-harness": {
			"version": 4,
			"apps": map[string]any{
				"harness-both": map[string]any{},
			},
		},
	}
	opts := ParseOptions{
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
				return nil, NewConfigError("CONFIG_ERROR", "missing preset")
			}
			return p, nil
		},
	}

	t.Run("global config allows global-scoped harness", func(t *testing.T) {
		cfg, err := ParseGlobalConfig(map[string]any{
			"version": 4,
			"apps": map[string]any{
				"harness-global": map[string]any{},
			},
		}, opts)
		if err != nil {
			t.Fatalf("ParseGlobalConfig unexpected error: %v", err)
		}
		if len(cfg.Apps) != 1 || cfg.Apps[0].App != "harness-global" || !cfg.Apps[0].Enabled {
			t.Fatalf("cfg.Apps = %+v, want enabled harness-global", cfg.Apps)
		}
	})

	t.Run("global config allows preset with harness", func(t *testing.T) {
		cfg, err := ParseGlobalConfig(map[string]any{
			"version": 4,
			"presets": []any{map[string]any{"app": "official", "name": "with-harness"}},
		}, opts)
		if err != nil {
			t.Fatalf("ParseGlobalConfig preset unexpected error: %v", err)
		}
		if len(cfg.Apps) != 1 || cfg.Apps[0].App != "harness-both" || !cfg.Apps[0].Enabled {
			t.Fatalf("cfg.Apps = %+v, want enabled harness-both", cfg.Apps)
		}
	})

	projectRejectCases := []struct {
		name string
		raw  map[string]any
	}{
		{
			name: "project config rejects global-scoped harness",
			raw: map[string]any{
				"version": 4,
				"kind":    "repo",
				"repo":    "acme/demo",
				"apps": map[string]any{
					"fg":             map[string]any{},
					"harness-global": map[string]any{},
				},
			},
		},
		{
			name: "project config rejects dual-scoped harness",
			raw: map[string]any{
				"version": 4,
				"kind":    "repo",
				"repo":    "acme/demo",
				"apps": map[string]any{
					"fg":           map[string]any{},
					"harness-both": map[string]any{},
				},
			},
		},
		{
			name: "project config rejects project-scoped harness",
			raw: map[string]any{
				"version": 4,
				"kind":    "repo",
				"repo":    "acme/demo",
				"apps": map[string]any{
					"fg":              map[string]any{},
					"harness-project": map[string]any{},
				},
			},
		},
		{
			name: "project-expanded preset rejects harness binding",
			raw: map[string]any{
				"version": 4,
				"kind":    "repo",
				"repo":    "acme/demo",
				"presets": []any{map[string]any{"app": "official", "name": "with-harness"}},
				"apps": map[string]any{
					"fg": map[string]any{},
				},
			},
		},
	}

	for _, tc := range projectRejectCases {
		t.Run(tc.name, func(t *testing.T) {
			projOpts := opts
			projOpts.ActivationScope = "project"
			cfg, err := ParseConfig(tc.raw, "", projOpts)
			if err == nil {
				t.Fatalf("ParseConfig succeeded (%+v), want ConfigError", cfg)
			}
			var ce *ConfigError
			if !errors.As(err, &ce) {
				t.Fatalf("ParseConfig err = %T (%v), want *ConfigError", err, err)
			}
		})
	}
}
