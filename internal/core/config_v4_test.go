package core

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func v4TestManifestLoader(app string) (map[string]any, error) {
	switch app {
	case "github":
		return map[string]any{"provides": []any{"forge"}, "scopes": []any{"project"}}, nil
	case "check-run":
		return map[string]any{"provides": []any{"reviewer"}, "scopes": []any{"project"}}, nil
	case "host-barrier":
		return map[string]any{
			"provides": []any{"guard"},
			"scopes":   []any{"global", "project"},
			"guard":    map[string]any{"barriers": []any{"host_checkout_write"}},
		}, nil
	case "engine-self-protection":
		return map[string]any{
			"provides": []any{"guard"},
			"scopes":   []any{"global"},
			"guard":    map[string]any{"barriers": []any{"engine_perimeter"}},
		}, nil
	default:
		return map[string]any{"provides": []any{"reviewer"}, "scopes": []any{"global", "project"}}, nil
	}
}

func assertMigrationErr(t *testing.T, err error, label string) {
	t.Helper()
	assertConfigErr(t, err, "CONFIG_ERROR")
	lo := strings.ToLower(err.Error())
	if !strings.Contains(lo, "pr_gate_required") && !strings.Contains(lo, "v4") && !strings.Contains(lo, "removed") {
		t.Errorf("%s: expected clear v4 migration error mentioning pr_gate_required/v4/removed, got %q", label, err.Error())
	}
}

func TestConfigVersionIsV4(t *testing.T) {
	if ConfigVersion != 4 {
		t.Fatalf("ConfigVersion = %d, want 4", ConfigVersion)
	}
	if len(SupportedVersions) != 1 || SupportedVersions[0] != 4 {
		t.Fatalf("SupportedVersions = %v, want [4]", SupportedVersions)
	}
	if PresetKeys["pr_gate_required"] {
		t.Errorf("PresetKeys must not allow pr_gate_required in v4")
	}
}

func TestConfigV4RejectsVersion3AndPRGateRequired(t *testing.T) {
	opts := ParseOptions{AppManifestLoader: v4TestManifestLoader}

	t.Run("ParseConfig rejects version 3", func(t *testing.T) {
		raw := map[string]any{
			"version":        3,
			"kind":           "repo",
			"repo":           "acme/demo",
			"default_branch": "main",
			"apps":           map[string]any{"github": map[string]any{}},
		}
		if _, err := ParseConfig(raw, "/tmp/demo", opts); err == nil {
			t.Fatalf("ParseConfig accepted version 3, want ConfigError")
		} else {
			assertConfigErr(t, err, "CONFIG_ERROR")
		}
	})

	t.Run("ParseGlobalConfig rejects version 3", func(t *testing.T) {
		raw := map[string]any{
			"version": 3,
			"apps":    map[string]any{"engine-self-protection": map[string]any{}},
		}
		if _, err := ParseGlobalConfig(raw, opts); err == nil {
			t.Fatalf("ParseGlobalConfig accepted version 3, want ConfigError")
		} else {
			assertConfigErr(t, err, "CONFIG_ERROR")
		}
	})

	t.Run("ParseConfig rejects top-level pr_gate_required", func(t *testing.T) {
		for _, val := range []bool{true, false} {
			raw := map[string]any{
				"version":          4,
				"kind":             "repo",
				"repo":             "acme/demo",
				"default_branch":   "main",
				"pr_gate_required": val,
				"apps":             map[string]any{"github": map[string]any{}},
			}
			_, err := ParseConfig(raw, "/tmp/demo", opts)
			assertMigrationErr(t, err, "ParseConfig top-level pr_gate_required")
		}
	})

	t.Run("ValidateUntrustedFields rejects pr_gate_required", func(t *testing.T) {
		err := ValidateUntrustedFields(map[string]any{"version": 4, "pr_gate_required": true}, "CONFIG_ERROR", nil)
		assertMigrationErr(t, err, "ValidateUntrustedFields pr_gate_required")
	})

	t.Run("ValidatePresetUntrustedFields rejects pr_gate_required", func(t *testing.T) {
		err := ValidatePresetUntrustedFields(map[string]any{"version": 4, "pr_gate_required": false}, "CONFIG_ERROR", nil)
		assertMigrationErr(t, err, "ValidatePresetUntrustedFields pr_gate_required")
	})

	t.Run("ParseConfig rejects pr_gate_required inside GateOverride", func(t *testing.T) {
		raw := map[string]any{
			"version":        4,
			"kind":           "repo",
			"repo":           "acme/demo",
			"default_branch": "main",
			"apps":           map[string]any{"github": map[string]any{}},
			"overrides": []any{
				map[string]any{
					"id":               "legacy-ovr",
					"scope":            map[string]any{"repo": "acme/demo", "session": "s-1"},
					"pr_gate_required": false,
					"reason":           "legacy override",
					"expires_at":       "2099-01-01T00:00:00Z",
				},
			},
		}
		_, err := ParseConfig(raw, "/tmp/demo", opts)
		assertMigrationErr(t, err, "GateOverride pr_gate_required")
	})

	t.Run("ParseConfig rejects preset with version 3", func(t *testing.T) {
		pOpts := ParseOptions{
			AppManifestLoader: v4TestManifestLoader,
			PresetLoader: func(app, name string) (map[string]any, error) {
				return map[string]any{"version": 3, "apps": map[string]any{"github": map[string]any{}}}, nil
			},
		}
		raw := map[string]any{
			"version":        4,
			"kind":           "repo",
			"repo":           "acme/demo",
			"default_branch": "main",
			"presets":        []any{map[string]any{"app": "official", "name": "v3-preset"}},
		}
		if _, err := ParseConfig(raw, "/tmp/demo", pOpts); err == nil {
			t.Fatalf("ParseConfig accepted v3 preset, want ConfigError")
		} else {
			assertConfigErr(t, err, "CONFIG_ERROR")
		}
	})

	t.Run("ParseConfig rejects preset with pr_gate_required", func(t *testing.T) {
		pOpts := ParseOptions{
			AppManifestLoader: v4TestManifestLoader,
			PresetLoader: func(app, name string) (map[string]any, error) {
				return map[string]any{
					"version":          4,
					"pr_gate_required": true,
					"apps":             map[string]any{"github": map[string]any{}},
				}, nil
			},
		}
		raw := map[string]any{
			"version":        4,
			"kind":           "repo",
			"repo":           "acme/demo",
			"default_branch": "main",
			"presets":        []any{map[string]any{"app": "official", "name": "legacy-preset"}},
		}
		_, err := ParseConfig(raw, "/tmp/demo", pOpts)
		assertMigrationErr(t, err, "preset pr_gate_required")
	})
}

func TestConfigV4AcceptsMinimalProjectAndScopedHostBarrierOverride(t *testing.T) {
	opts := ParseOptions{AppManifestLoader: v4TestManifestLoader}

	minimal := map[string]any{
		"version":        4,
		"kind":           "repo",
		"repo":           "acme/demo",
		"default_branch": "main",
		"apps": map[string]any{
			"github": map[string]any{},
			"ci":     map[string]any{"app": "check-run", "options": map[string]any{"require_ci": true}},
		},
	}
	cfg, err := ParseConfig(minimal, "/tmp/demo", opts)
	if err != nil {
		t.Fatalf("ParseConfig minimal v4 failed: %v", err)
	}
	if cfg.Version != 4 {
		t.Errorf("cfg.Version = %d, want 4", cfg.Version)
	}
	if len(cfg.Apps) != 2 {
		t.Fatalf("len(cfg.Apps) = %d, want 2", len(cfg.Apps))
	}

	gCfg, err := ParseGlobalConfig(map[string]any{
		"version": 4,
		"apps":    map[string]any{"engine-self-protection": map[string]any{"enabled": true}},
	}, opts)
	if err != nil {
		t.Fatalf("ParseGlobalConfig v4 failed: %v", err)
	}
	if gCfg.Version != 4 {
		t.Errorf("gCfg.Version = %d, want 4", gCfg.Version)
	}

	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	withOverride := map[string]any{
		"version":        4,
		"kind":           "repo",
		"repo":           "acme/demo",
		"default_branch": "main",
		"apps": map[string]any{
			"github":       map[string]any{},
			"host-barrier": map[string]any{},
		},
		"overrides": []any{
			map[string]any{
				"id":         "allow-host-edits-session",
				"scope":      map[string]any{"repo": "acme/demo", "session": "sess-allow"},
				"apps":       map[string]any{"host-barrier": map[string]any{"enabled": false}},
				"reason":     "owner approved local hotfix",
				"expires_at": "2026-12-22T00:00:00Z",
			},
		},
	}
	ovrCfg, err := ParseConfig(withOverride, "/tmp/demo", ParseOptions{
		AppManifestLoader: v4TestManifestLoader,
		Now:               &now,
		RequireUnexpired:  true,
	})
	if err != nil {
		t.Fatalf("ParseConfig v4 with override failed: %v", err)
	}

	sessMatch := "sess-allow"
	effMatch, _, err := ResolveEffectiveConfig(context.Background(), ovrCfg, ResolveOptions{SessionID: &sessMatch, Now: &now})
	if err != nil {
		t.Fatalf("ResolveEffectiveConfig(match): %v", err)
	}
	for _, b := range effMatch.Apps {
		if b.App == "host-barrier" && b.Enabled {
			t.Errorf("matching session override should disable host-barrier, got Enabled=true")
		}
	}

	sessOther := "sess-other"
	effOther, _, err := ResolveEffectiveConfig(context.Background(), ovrCfg, ResolveOptions{SessionID: &sessOther, Now: &now})
	if err != nil {
		t.Fatalf("ResolveEffectiveConfig(other): %v", err)
	}
	for _, b := range effOther.Apps {
		if b.App == "host-barrier" && !b.Enabled {
			t.Errorf("non-matching session should keep host-barrier enabled, got Enabled=false")
		}
	}
}

func TestLoadConfigStripsUTF8BOM(t *testing.T) {
	projRoot := t.TempDir()
	dgDir := filepath.Join(projRoot, ".delivery-gate")
	if err := os.MkdirAll(dgDir, 0o755); err != nil {
		t.Fatalf("mkdir .delivery-gate: %v", err)
	}
	payload := append(
		[]byte{0xEF, 0xBB, 0xBF},
		[]byte(`{"version":4,"kind":"repo","repo":"acme/demo","default_branch":"main","apps":{"github":{}}}`)...,
	)
	if err := os.WriteFile(filepath.Join(dgDir, "config.json"), payload, 0o600); err != nil {
		t.Fatalf("write config.json: %v", err)
	}
	cfg, err := LoadConfig(projRoot, ParseOptions{AppManifestLoader: v4TestManifestLoader})
	if err != nil {
		t.Fatalf("LoadConfig failed on UTF-8 BOM config.json: %v", err)
	}
	if cfg.Version != 4 || cfg.Repo != "acme/demo" {
		t.Errorf("LoadConfig BOM result = (version=%d, repo=%q), want (4, %q)", cfg.Version, cfg.Repo, "acme/demo")
	}
}
