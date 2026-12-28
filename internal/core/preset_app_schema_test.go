package core

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestPresetKeysIncludeMetadataFields(t *testing.T) {
	for _, key := range []string{"preset_type", "folder"} {
		if !PresetKeys[key] {
			t.Errorf("PresetKeys missing %q", key)
		}
		if PresetForbiddenKeys[key] {
			t.Errorf("PresetForbiddenKeys must not contain %q", key)
		}
	}
}

func TestValidatePresetType(t *testing.T) {
	for _, valid := range []string{"general", "project"} {
		got, err := ValidatePresetType(valid, "CONFIG_ERROR")
		if err != nil {
			t.Errorf("ValidatePresetType(%q) unexpected error: %v", valid, err)
		}
		if got != valid {
			t.Errorf("ValidatePresetType(%q) = %q, want %q", valid, got, valid)
		}
	}

	invalidCases := []any{
		"", "PROJECT", "General", "local", "repo", " ", 123, nil, true,
	}
	for _, bad := range invalidCases {
		_, err := ValidatePresetType(bad, "SCHEMA_BAD_TYPE")
		if err == nil {
			t.Errorf("ValidatePresetType(%#v) expected error, got nil", bad)
			continue
		}
		var ce *ConfigError
		if errors.As(err, &ce) && ce.Code != "SCHEMA_BAD_TYPE" {
			t.Errorf("ValidatePresetType(%#v) code = %q, want %q", bad, ce.Code, "SCHEMA_BAD_TYPE")
		}
	}
}

func TestValidatePresetFolder(t *testing.T) {
	validCases := []string{"team", "org/project-a", "a_b/c.d/e-f", "v1"}
	for _, valid := range validCases {
		got, err := ValidatePresetFolder(valid, "CONFIG_ERROR")
		if err != nil {
			t.Errorf("ValidatePresetFolder(%q) unexpected error: %v", valid, err)
		}
		if got != valid {
			t.Errorf("ValidatePresetFolder(%q) = %q, want %q", valid, got, valid)
		}
	}

	invalidCases := []any{
		"", "/abs", "/a/b", "trailing/", "a/b/", "a//b",
		"..", "../up", "a/../b", "a/..",
		".", "./a", "a/./b",
		"a\\b", "C:/foo", "has space", "a/b\nc", " leading", "trailing ",
		123, nil,
	}
	for _, bad := range invalidCases {
		_, err := ValidatePresetFolder(bad, "SCHEMA_BAD_FOLDER")
		if err == nil {
			t.Errorf("ValidatePresetFolder(%#v) expected error, got nil", bad)
			continue
		}
		var ce *ConfigError
		if errors.As(err, &ce) && ce.Code != "SCHEMA_BAD_FOLDER" {
			t.Errorf("ValidatePresetFolder(%#v) code = %q, want %q", bad, ce.Code, "SCHEMA_BAD_FOLDER")
		}
	}
}

func TestValidatePresetUntrustedFieldsMetadata(t *testing.T) {
	validPreset := map[string]any{
		"preset_type": "project",
		"folder":      "org/project-a",
	}
	if err := ValidatePresetUntrustedFields(validPreset, "CONFIG_ERROR", nil); err != nil {
		t.Fatalf("ValidatePresetUntrustedFields(valid) unexpected error: %v", err)
	}

	validGeneral := map[string]any{
		"preset_type": "general",
	}
	if err := ValidatePresetUntrustedFields(validGeneral, "CONFIG_ERROR", nil); err != nil {
		t.Fatalf("ValidatePresetUntrustedFields(general) unexpected error: %v", err)
	}

	for _, bad := range []map[string]any{
		{"preset_type": "PROJECT"},
		{"preset_type": 42},
		{"folder": "/abs"},
		{"folder": "a/../b"},
		{"folder": "has space"},
	} {
		if err := ValidatePresetUntrustedFields(bad, "CONFIG_ERROR", nil); err == nil {
			t.Errorf("ValidatePresetUntrustedFields(%#v) expected error, got nil", bad)
		}
	}

	for _, key := range []string{"preset_type", "folder"} {
		cfg := map[string]any{key: "general"}
		if key == "folder" {
			cfg[key] = "team/app"
		}
		if err := ValidateUntrustedFields(cfg, "CONFIG_ERROR", nil); err == nil {
			t.Errorf("ValidateUntrustedFields(%#v) expected error on non-preset config, got nil", cfg)
		}
	}
}

func TestParseAndResolvePresetTypePolicy(t *testing.T) {
	forgeManifest := func(app string) (map[string]any, error) {
		if app == "demo-forge" {
			return map[string]any{
				"provides": []any{"forge"},
				"scopes":   []any{"project"},
			}, nil
		}
		return nil, NewConfigError("NOT_FOUND", "unknown app: "+app)
	}

	repoConfigFor := func(app, name string) map[string]any {
		return map[string]any{
			"version": ConfigVersion,
			"repo":    "acme/demo",
			"presets": []any{map[string]any{"app": app, "name": name}},
			"apps":    map[string]any{"demo-forge": map[string]any{"enabled": true}},
		}
	}

	presets := map[string]map[string]any{
		"official/proj": {
			"version":     ConfigVersion,
			"preset_type": "project",
		},
		"official/gen": {
			"version":     ConfigVersion,
			"preset_type": "general",
		},
		"my-org/proj": {
			"version":     ConfigVersion,
			"preset_type": "project",
			"folder":      "acme/app",
		},
	}

	opts := ParseOptions{
		AppManifestLoader: forgeManifest,
		PresetLoader: func(app, name string) (map[string]any, error) {
			if pd, ok := presets[app+"/"+name]; ok {
				return pd, nil
			}
			return nil, NewConfigError("NOT_FOUND", "missing preset")
		},
	}

	if _, err := ParseConfig(repoConfigFor("official", "proj"), t.TempDir(), opts); err == nil {
		t.Errorf("ParseConfig accepted official preset with preset_type=project")
	}

	genCfg, err := ParseConfig(repoConfigFor("official", "gen"), t.TempDir(), opts)
	if err != nil {
		t.Fatalf("ParseConfig rejected official preset with preset_type=general: %v", err)
	}
	if _, _, err := ResolveEffectiveConfig(context.Background(), genCfg, ResolveOptions{}); err != nil {
		t.Fatalf("ResolveEffectiveConfig failed for official general preset: %v", err)
	}

	orgCfg, err := ParseConfig(repoConfigFor("my-org", "proj"), t.TempDir(), opts)
	if err != nil {
		t.Fatalf("ParseConfig rejected non-official project preset: %v", err)
	}
	if _, _, err := ResolveEffectiveConfig(context.Background(), orgCfg, ResolveOptions{}); err != nil {
		t.Fatalf("ResolveEffectiveConfig failed for non-official project preset: %v", err)
	}
}

func TestValidateKebabTags(t *testing.T) {
	validCases := []any{
		[]any{},
		[]any{"go", "code-review", "ci-cd", "v2", "123"},
		[]string{"security", "pre-commit"},
	}
	for _, valid := range validCases {
		if err := ValidateKebabTags(valid, "CONFIG_ERROR"); err != nil {
			t.Errorf("ValidateKebabTags(%#v) unexpected error: %v", valid, err)
		}
	}

	invalidCases := []any{
		"not-a-slice",
		[]any{"Upper"},
		[]any{"under_score"},
		[]any{"-leading"},
		[]any{"trailing-"},
		[]any{"double--dash"},
		[]any{"has space"},
		[]any{""},
		[]any{123},
	}
	for _, bad := range invalidCases {
		err := ValidateKebabTags(bad, "SCHEMA_BAD_TAG")
		if err == nil {
			t.Errorf("ValidateKebabTags(%#v) expected error, got nil", bad)
			continue
		}
		var ce *ConfigError
		if errors.As(err, &ce) && ce.Code != "SCHEMA_BAD_TAG" {
			t.Errorf("ValidateKebabTags(%#v) code = %q, want %q", bad, ce.Code, "SCHEMA_BAD_TAG")
		}
	}
}

func TestValidateMinEngineVersion(t *testing.T) {
	validCases := []string{
		"0.1.0",
		"1.0.0",
		"v3.0.0",
		"3.1.2-alpha.1",
		"2.0.0+build.1",
		"1.2.3-rc.1+sha.abc",
	}
	for _, valid := range validCases {
		got, err := ValidateMinEngineVersion(valid, "CONFIG_ERROR")
		if err != nil {
			t.Errorf("ValidateMinEngineVersion(%q) unexpected error: %v", valid, err)
		}
		if got != valid {
			t.Errorf("ValidateMinEngineVersion(%q) = %q, want %q", valid, got, valid)
		}
	}

	invalidCases := []any{
		"", "1.0", "01.0.0", "v1", "latest", "1.0.0-", "1.0.0+", "1.2.3.4", 123, nil,
	}
	for _, bad := range invalidCases {
		_, err := ValidateMinEngineVersion(bad, "SCHEMA_BAD_VERSION")
		if err == nil {
			t.Errorf("ValidateMinEngineVersion(%#v) expected error, got nil", bad)
			continue
		}
		var ce *ConfigError
		if errors.As(err, &ce) && ce.Code != "SCHEMA_BAD_VERSION" {
			t.Errorf("ValidateMinEngineVersion(%#v) code = %q, want %q", bad, ce.Code, "SCHEMA_BAD_VERSION")
		}
	}
}

func TestPresetScopeKey(t *testing.T) {
	if !PresetKeys["scope"] {
		t.Errorf("PresetKeys missing \"scope\"")
	}
	if PresetForbiddenKeys["scope"] {
		t.Errorf("PresetForbiddenKeys must not contain \"scope\"")
	}

	for _, valid := range []string{"global", "project"} {
		preset := map[string]any{"scope": valid}
		if err := ValidatePresetUntrustedFields(preset, "CONFIG_ERROR", nil); err != nil {
			t.Errorf("ValidatePresetUntrustedFields(scope=%q) unexpected error: %v", valid, err)
		}
	}

	invalidValues := []any{
		"",
		"invalid",
		123,
		true,
		[]any{"global"},
	}
	for _, bad := range invalidValues {
		preset := map[string]any{"scope": bad}
		err := ValidatePresetUntrustedFields(preset, "CONFIG_ERROR", nil)
		if err == nil {
			t.Errorf("ValidatePresetUntrustedFields(scope=%#v) expected error, got nil", bad)
			continue
		}
		var ce *ConfigError
		if !errors.As(err, &ce) {
			t.Errorf("ValidatePresetUntrustedFields(scope=%#v) expected *ConfigError, got %T: %v", bad, err, err)
			continue
		}
		if ce.Code != "CONFIG_ERROR" {
			t.Errorf("ValidatePresetUntrustedFields(scope=%#v) code = %q, want %q", bad, ce.Code, "CONFIG_ERROR")
		}
	}

	for _, scopeVal := range []any{"global", "project"} {
		cfg := map[string]any{"scope": scopeVal}
		err := validateUntrustedFields(cfg, "CONFIG_ERROR", nil, false)
		if err == nil {
			t.Errorf("validateUntrustedFields(scope=%#v, false) expected error, got nil", scopeVal)
			continue
		}
		var ce *ConfigError
		if !errors.As(err, &ce) {
			t.Errorf("validateUntrustedFields(scope=%#v, false) expected *ConfigError, got %T: %v", scopeVal, err, err)
			continue
		}
		if ce.Code != "CONFIG_ERROR" {
			t.Errorf("validateUntrustedFields(scope=%#v, false) code = %q, want %q", scopeVal, ce.Code, "CONFIG_ERROR")
		}
		if !strings.Contains(ce.Message, "preset-only key") {
			t.Errorf("validateUntrustedFields(scope=%#v, false) message = %q, want substring %q", scopeVal, ce.Message, "preset-only key")
		}
	}
}
