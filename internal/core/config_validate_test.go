package core

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func assertConfigErr(t *testing.T, err error, wantCode string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected ConfigError(%q), got nil", wantCode)
	}
	var ce *ConfigError
	if !errors.As(err, &ce) {
		t.Fatalf("expected *ConfigError, got %T (%v)", err, err)
	}
	if ce.Code != wantCode {
		t.Errorf("ConfigError.Code = %q, want %q (msg: %s)", ce.Code, wantCode, ce.Message)
	}
	if ce.Error() == "" {
		t.Errorf("ConfigError.Error() returned empty string")
	}
}

func TestConfigConstantsAndKeySets(t *testing.T) {
	if len(SupportedVersions) != 1 || SupportedVersions[0] != 4 {
		t.Fatalf("SupportedVersions = %v, want [4]", SupportedVersions)
	}
	if MaxPresetDepth != 3 {
		t.Errorf("MaxPresetDepth = %d, want 3", MaxPresetDepth)
	}
	if MaxInheritDepth != 3 {
		t.Errorf("MaxInheritDepth = %d, want 3", MaxInheritDepth)
	}
	if MaxOverrideTTL != 7*24*time.Hour {
		t.Errorf("MaxOverrideTTL = %v, want 168h", MaxOverrideTTL)
	}
	for _, k := range []string{"workspace", "forge", "trackers", "hooks", "gates"} {
		if !LegacyTopKeys[k] {
			t.Errorf("LegacyTopKeys missing %q", k)
		}
	}
	for _, k := range []string{"version", "kind", "inherit", "repo", "default_branch", "presets", "roles", "apps", "path_rules", "overrides", "repos"} {
		if !TopKeysV4[k] {
			t.Errorf("TopKeysV4 missing %q", k)
		}
	}
	for _, k := range []string{"provides", "priority", "run_last", "evaluates_on_findings", "singleton", "option_weakening", "default_hooks"} {
		if !ManifestOnlyKeys[k] {
			t.Errorf("ManifestOnlyKeys missing %q", k)
		}
	}
	for _, k := range []string{"enabled", "options"} {
		if !RoleKeys[k] {
			t.Errorf("RoleKeys missing %q", k)
		}
	}
	for _, k := range []string{"app", "enabled", "hooks", "options"} {
		if !AppReservedKeys[k] {
			t.Errorf("AppReservedKeys missing %q", k)
		}
	}
}

func TestValidateIdentRelSlashSlugRepoKeyAndTags(t *testing.T) {
	got, err := ValidateIdent("  app_1.v2-beta  ", "app", "CONFIG_ERROR")
	if err != nil || got != "app_1.v2-beta" {
		t.Fatalf("ValidateIdent valid = (%q, %v), want (app_1.v2-beta, nil)", got, err)
	}
	for _, bad := range []any{"", "   ", ".", "..", "a..b", "a/b", "a b", "a\x00b", 123, nil} {
		if _, err := ValidateIdent(bad, "id", "CONFIG_ERROR"); err == nil {
			t.Errorf("ValidateIdent(%#v) unexpectedly succeeded", bad)
		}
	}

	got, err = ValidateRelSlash(" docs/guide.md ", "glob", "CONFIG_ERROR")
	if err != nil || got != "docs/guide.md" {
		t.Fatalf("ValidateRelSlash valid = (%q, %v)", got, err)
	}
	for _, bad := range []any{"", " ", "/abs/path", "a\\b", "../x", "a/../b", "a..b", "a\x00b", "a\x07b", 42} {
		if _, err := ValidateRelSlash(bad, "p", "CONFIG_ERROR"); err == nil {
			t.Errorf("ValidateRelSlash(%#v) unexpectedly succeeded", bad)
		}
	}

	got, err = ValidateSlug("acme/service", "repo", "CONFIG_ERROR")
	if err != nil || got != "acme/service" {
		t.Fatalf("ValidateSlug valid = (%q, %v)", got, err)
	}
	for _, bad := range []any{"", "noslash", "/acme/repo", "acme/", "acme//repo", "acme/.", "../repo", "acme\\repo"} {
		if _, err := ValidateSlug(bad, "repo", "CONFIG_ERROR"); err == nil {
			t.Errorf("ValidateSlug(%#v) unexpectedly succeeded", bad)
		}
	}

	got, err = ValidateRepoKey("platform/crm-v2.0", "rk", "CONFIG_ERROR")
	if err != nil || got != "platform/crm-v2.0" {
		t.Fatalf("ValidateRepoKey valid = (%q, %v)", got, err)
	}
	badRepoKeys := []any{
		`"platform/crm"`, "'platform/crm'", "platform crm", " crm", "crm ", " ", "",
		"a//b", "/platform/crm", "platform/crm/", "/", ".", "..", "a/./b", "a/../b", `platform\crm`, 99,
	}
	for _, bad := range badRepoKeys {
		if _, err := ValidateRepoKey(bad, "rk", "CONFIG_ERROR"); err == nil {
			t.Errorf("ValidateRepoKey(%#v) unexpectedly succeeded", bad)
		}
	}

	if err := ValidateTags([]any{"go", "core"}, "CONFIG_ERROR"); err != nil {
		t.Fatalf("ValidateTags valid failed: %v", err)
	}
	if err := ValidateTags([]string{"go"}, "CONFIG_ERROR"); err != nil {
		t.Fatalf("ValidateTags []string failed: %v", err)
	}
	for _, bad := range []any{"not-a-list", []any{""}, []any{"  "}, []any{123}} {
		assertConfigErr(t, ValidateTags(bad, "CONFIG_ERROR"), "CONFIG_ERROR")
	}
}

func TestWalkUntrustedAndValidateUntrustedRaw(t *testing.T) {
	valid := map[string]any{
		"version":        4,
		"kind":           "repo",
		"repo":           "acme/example",
		"default_branch": "main",
		"tags":           []any{"backend", "core"},
		"roles": map[string]any{
			"reviewer": map[string]any{"enabled": true, "options": map[string]any{"strict": true}},
		},
		"apps": map[string]any{
			"forge": map[string]any{"app": "forge-app", "enabled": true},
			"check": map[string]any{
				"app": "check-app",
				"options": map[string]any{
					"test_globs": []any{"tests/**"},
				},
				"hooks": []any{
					map[string]any{"app": "check-app", "action": "run"},
				},
			},
		},
		"presets": []any{
			map[string]any{"app": "org", "name": "base"},
		},
		"path_rules": []any{
			map[string]any{
				"name":                 "docs",
				"when_all_files_match": []any{"docs/**", "*.md"},
				"apps":                 map[string]any{"check": map[string]any{"enabled": false}},
			},
		},
		"overrides": []any{
			map[string]any{
				"id":     "ovr-1",
				"reason": "See https://example.com/ticket/1 for context",
				"apps":   map[string]any{"check": map[string]any{"enabled": false}},
			},
		},
	}
	if _, err := ValidateUntrustedRaw(valid, "CONFIG_ERROR"); err != nil {
		t.Fatalf("ValidateUntrustedRaw valid failed: %v", err)
	}

	// Workspace repos map allows repo keys matching ForbiddenConfigKeys (e.g. "url" or "sources").
	validWorkspace := map[string]any{
		"version": 4,
		"kind":    "workspace",
		"repos": map[string]any{
			"platform/sources": map[string]any{
				"repo": "acme/sources",
			},
			"url": map[string]any{
				"repo": "acme/url",
			},
		},
	}
	if _, err := ValidateUntrustedRaw(validWorkspace, "CONFIG_ERROR"); err != nil {
		t.Fatalf("ValidateUntrustedRaw workspace failed: %v", err)
	}

	homeSample := "/" + "home/user/.config"
	winDriveSample := "C:" + `\Users\user\work`
	badCases := []struct {
		name string
		raw  any
	}{
		{"non_map", []any{"x"}},
		{"legacy_gates", map[string]any{"gates": map[string]any{"pr_gate_required": true}}},
		{"legacy_workspace", map[string]any{"workspace": map[string]any{}}},
		{"legacy_forge", map[string]any{"forge": map[string]any{}}},
		{"legacy_trackers", map[string]any{"trackers": []any{}}},
		{"legacy_hooks", map[string]any{"hooks": []any{}}},
		{"manifest_provides", map[string]any{"apps": map[string]any{"x": map[string]any{"app": "a", "provides": []any{"reviewer"}}}}},
		{"manifest_option_weakening", map[string]any{"apps": map[string]any{"x": map[string]any{"app": "a", "options": map[string]any{"option_weakening": map[string]any{}}}}}},
		{"manifest_priority", map[string]any{"apps": map[string]any{"x": map[string]any{"app": "a", "priority": 1}}}},
		{"manifest_run_last", map[string]any{"apps": map[string]any{"x": map[string]any{"app": "a", "run_last": true}}}},
		{"manifest_evaluates_on_findings", map[string]any{"apps": map[string]any{"x": map[string]any{"app": "a", "evaluates_on_findings": true}}}},
		{"manifest_singleton", map[string]any{"apps": map[string]any{"x": map[string]any{"app": "a", "singleton": true}}}},
		{"manifest_default_hooks", map[string]any{"apps": map[string]any{"x": map[string]any{"app": "a", "default_hooks": []any{}}}}},
		{"forbidden_key_rules_dir", map[string]any{"apps": map[string]any{"x": map[string]any{"app": "a", "rules_dir": ".delivery-gate/rules"}}}},
		{"forbidden_key_url", map[string]any{"apps": map[string]any{"x": map[string]any{"app": "a", "url": "safe"}}}},
		{"https_url_in_value", map[string]any{"apps": map[string]any{"x": map[string]any{"app": "a", "note": "https://evil.example/x"}}}},
		{"file_url_in_value", map[string]any{"apps": map[string]any{"x": map[string]any{"app": "a", "note": "file:///etc/passwd"}}}},
		{"home_path", map[string]any{"apps": map[string]any{"x": map[string]any{"app": "a", "note": homeSample}}}},
		{"win_drive_path", map[string]any{"apps": map[string]any{"x": map[string]any{"app": "a", "note": winDriveSample}}}},
		{"null_byte", map[string]any{"apps": map[string]any{"x": map[string]any{"app": "a", "note": "abc\x00def"}}}},
		{"control_char", map[string]any{"apps": map[string]any{"x": map[string]any{"app": "a", "note": "abc\x1bdef"}}}},
		{"bad_glob_abs", map[string]any{"apps": map[string]any{"x": map[string]any{"app": "a", "test_globs": []any{"/abs/*.go"}}}}},
		{"bad_app_id", map[string]any{"apps": map[string]any{"../bad": map[string]any{"app": "a"}}}},
		{"bad_path_rule_glob", map[string]any{"path_rules": []any{map[string]any{"name": "r", "when_all_files_match": []any{"../x"}}}}},
		{"path_rule_legacy_gates", map[string]any{"path_rules": []any{map[string]any{"name": "r", "when_all_files_match": []any{"docs/**"}, "gates": map[string]any{}}}}},
		{"bad_workspace_repo_key", map[string]any{"version": 4, "kind": "workspace", "repos": map[string]any{"../bad": map[string]any{"repo": "acme/x"}}}},
		{"bad_workspace_child_legacy", map[string]any{"version": 4, "kind": "workspace", "repos": map[string]any{"svc": map[string]any{"repo": "acme/x", "gates": map[string]any{}}}}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ValidateUntrustedRaw(tc.raw, "CONFIG_ERROR")
			assertConfigErr(t, err, "CONFIG_ERROR")
		})
	}
}

func TestHashSessionIDAndParseUTCTimestamp(t *testing.T) {
	got := HashSessionID("session-123")
	if len(got) != 64 {
		t.Fatalf("HashSessionID length = %d, want 64", len(got))
	}
	if got != HashSessionID("session-123") {
		t.Errorf("HashSessionID not deterministic")
	}
	if got == HashSessionID("session-456") {
		t.Errorf("HashSessionID collision on distinct inputs")
	}
	if got != strings.ToLower(got) {
		t.Errorf("HashSessionID must be lowercase hex, got %q", got)
	}

	tsZ, err := ParseUTCTimestamp("2026-12-16T12:00:00Z")
	if err != nil {
		t.Fatalf("ParseUTCTimestamp Z failed: %v", err)
	}
	if tsZ.Location() != time.UTC || tsZ.Year() != 2026 || tsZ.Hour() != 12 {
		t.Errorf("unexpected UTC time: %v", tsZ)
	}

	tsOffset, err := ParseUTCTimestamp("2026-12-16T14:30:00+02:30")
	if err != nil {
		t.Fatalf("ParseUTCTimestamp offset failed: %v", err)
	}
	if !tsOffset.Equal(tsZ) || tsOffset.Location() != time.UTC {
		t.Errorf("ParseUTCTimestamp offset = %v, want %v", tsOffset, tsZ)
	}

	for _, bad := range []any{"", "   ", "2026-12-16T12:00:00", "2026-12-16", "not-a-timestamp", 12345} {
		_, err := ParseUTCTimestamp(bad)
		assertConfigErr(t, err, "CONFIG_ERROR")
	}
}

func TestGlobMatch(t *testing.T) {
	cases := []struct {
		path    string
		pattern string
		want    bool
	}{
		{"docs/readme.md", "docs/**", true},
		{"docs/a/b/c.md", "docs/**", true},
		{"docs", "docs/**", false},
		{"readme.md", "**/*.md", true},
		{"a/b/readme.md", "**/*.md", true},
		{"./docs/readme.md", "./docs/*.md", true},
		{`docs\sub\guide.md`, "docs/**/*.md", true},
		{"a/b.txt", "a/?.txt", true},
		{"a/bc.txt", "a/?.txt", false},
		{"src/app.go", "src/*.go", true},
		{"src/sub/app.go", "src/*.go", false},
		{"a+b/c(1).txt", "a+b/c(1).txt", true},
		{"any/path/here", "**", true},
	}
	for _, tc := range cases {
		if got := GlobMatch(tc.path, tc.pattern); got != tc.want {
			t.Errorf("GlobMatch(%q, %q) = %v, want %v", tc.path, tc.pattern, got, tc.want)
		}
	}
}

func TestDeepMerge(t *testing.T) {
	base := map[string]any{
		"a": 1,
		"nested": map[string]any{
			"keep":     true,
			"override": "old",
		},
		"overrides": []any{"o1"},
	}
	over := map[string]any{
		"b": 2,
		"nested": map[string]any{
			"override": "new",
			"added":    3,
		},
		"overrides": []any{"o2"},
	}

	merged := DeepMerge(base, over)
	if merged["a"] != 1 || merged["b"] != 2 {
		t.Fatalf("top-level merge mismatch: %v", merged)
	}
	nested, ok := merged["nested"].(map[string]any)
	if !ok || nested["keep"] != true || nested["override"] != "new" || nested["added"] != 3 {
		t.Fatalf("nested merge mismatch: %v", merged["nested"])
	}
	ovrs, ok := merged["overrides"].([]any)
	if !ok || len(ovrs) != 2 || ovrs[0] != "o1" || ovrs[1] != "o2" {
		t.Fatalf("overrides concat mismatch: %v", merged["overrides"])
	}

	// Ensure base and over were not mutated.
	if base["nested"].(map[string]any)["override"] != "old" {
		t.Errorf("DeepMerge mutated base nested map")
	}
	if len(base["overrides"].([]any)) != 1 {
		t.Errorf("DeepMerge mutated base overrides slice")
	}
}

func TestValidateUntrustedRawGenericGlobOptionKeys(t *testing.T) {
	valid := map[string]any{
		"version": 4,
		"kind":    "repo",
		"apps": map[string]any{
			"custom": map[string]any{
				"app": "custom-app",
				"options": map[string]any{
					"custom_globs":     []any{"src/**", "docs/*.md"},
					"extra_path_globs": []any{"pkg/**/*.go"},
				},
			},
		},
	}
	if _, err := ValidateUntrustedRaw(valid, "CONFIG_ERROR"); err != nil {
		t.Fatalf("ValidateUntrustedRaw valid arbitrary *_globs failed: %v", err)
	}

	badCases := []struct {
		name string
		raw  map[string]any
	}{
		{
			name: "options_abs_path",
			raw: map[string]any{
				"version": 4,
				"apps": map[string]any{
					"custom": map[string]any{
						"app":     "custom-app",
						"options": map[string]any{"custom_globs": []any{"/abs/path/*.go"}},
					},
				},
			},
		},
		{
			name: "options_parent_traversal",
			raw: map[string]any{
				"version": 4,
				"apps": map[string]any{
					"custom": map[string]any{
						"app":     "custom-app",
						"options": map[string]any{"extra_path_globs": []any{"../escape/*.go"}},
					},
				},
			},
		},
		{
			name: "options_backslash",
			raw: map[string]any{
				"version": 4,
				"apps": map[string]any{
					"custom": map[string]any{
						"app":     "custom-app",
						"options": map[string]any{"arbitrary_globs": []any{`dir\file.go`}},
					},
				},
			},
		},
		{
			name: "options_non_list",
			raw: map[string]any{
				"version": 4,
				"apps": map[string]any{
					"custom": map[string]any{
						"app":     "custom-app",
						"options": map[string]any{"arbitrary_globs": "src/**"},
					},
				},
			},
		},
		{
			name: "entry_level_abs_path",
			raw: map[string]any{
				"version": 4,
				"apps": map[string]any{
					"custom": map[string]any{
						"app":          "custom-app",
						"custom_globs": []any{"/etc/passwd"},
					},
				},
			},
		},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ValidateUntrustedRaw(tc.raw, "CONFIG_ERROR")
			assertConfigErr(t, err, "CONFIG_ERROR")
		})
	}
}
