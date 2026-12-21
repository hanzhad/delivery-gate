package core

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestValidRolesIncludesSkillAndValidScopes(t *testing.T) {
	if !ValidRoles["skill"] {
		t.Fatalf("ValidRoles[\"skill\"] = false, want true")
	}
	if !ValidScopes["global"] || !ValidScopes["project"] {
		t.Fatalf("ValidScopes = %v, want global and project", ValidScopes)
	}
	if ValidScopes["local"] {
		t.Fatalf("ValidScopes[\"local\"] = true, want false (local is reserved for disk source)")
	}
}

func TestValidateScopesMatrix(t *testing.T) {
	cases := []struct {
		id     string
		raw    any
		want   []string
		wantOK bool
	}{
		{id: "project only", raw: []any{"project"}, want: []string{"project"}, wantOK: true},
		{id: "global only", raw: []any{"global"}, want: []string{"global"}, wantOK: true},
		{id: "global and project", raw: []any{"global", "project"}, want: []string{"global", "project"}, wantOK: true},
		{id: "project and global", raw: []any{"project", "global"}, want: []string{"project", "global"}, wantOK: true},
		{id: "typed string slice", raw: []string{"global"}, want: []string{"global"}, wantOK: true},
		{id: "empty slice rejected", raw: []any{}, wantOK: false},
		{id: "nil rejected", raw: nil, wantOK: false},
		{id: "non-slice rejected", raw: "project", wantOK: false},
		{id: "local reserved rejected", raw: []any{"local"}, wantOK: false},
		{id: "duplicate global rejected", raw: []any{"global", "global"}, wantOK: false},
		{id: "duplicate project rejected", raw: []any{"project", "project"}, wantOK: false},
		{id: "unknown scope rejected", raw: []any{"workspace"}, wantOK: false},
		{id: "whitespace scope rejected", raw: []any{" project "}, wantOK: false},
		{id: "non-string element rejected", raw: []any{123}, wantOK: false},
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			got, err := ValidateScopes(tc.raw, "CONFIG_ERROR")
			if tc.wantOK {
				if err != nil {
					t.Fatalf("ValidateScopes(%#v) unexpected err: %v", tc.raw, err)
				}
				if !slices.Equal(got, tc.want) {
					t.Fatalf("ValidateScopes(%#v) = %v, want %v", tc.raw, got, tc.want)
				}
				return
			}
			if err == nil {
				t.Fatalf("ValidateScopes(%#v) = %v, want error", tc.raw, got)
			}
			var ce *ConfigError
			if !errors.As(err, &ce) || ce.Code != "CONFIG_ERROR" {
				t.Fatalf("err = %T (%v), want *ConfigError(CONFIG_ERROR)", err, err)
			}
		})
	}
}

func TestParseConfigScopeEnforcementAndSkillRole(t *testing.T) {
	manifests := map[string]map[string]any{
		"forge-app": {"provides": []any{"forge"}, "scopes": []any{"global", "project"}},
		"proj-only": {"provides": []any{"reviewer"}},
		"glob-only": {"provides": []any{"guard"}, "scopes": []any{"global"}},
		"dual-app":  {"provides": []any{"skill"}, "scopes": []any{"global", "project"}},
		"bad-skill": {"kind": "skill", "provides": []any{"skill", "guard"}},
		"bad-scope": {"provides": []any{"skill"}, "scopes": []any{"local"}},
	}
	loader := func(name string) (map[string]any, error) {
		m, ok := manifests[name]
		if !ok {
			return nil, NewConfigError("CONFIG_ERROR", "missing:"+name)
		}
		return m, nil
	}
	baseCfg := func(apps map[string]any, roles map[string]any) map[string]any {
		cfg := map[string]any{
			"version": 4,
			"repo":    "acme/demo",
			"apps":    apps,
		}
		if roles != nil {
			cfg["roles"] = roles
		}
		return cfg
	}

	cases := []struct {
		id      string
		raw     map[string]any
		scope   string
		wantOK  bool
		wantSub string
	}{
		{
			id:     "default project scope accepts omitted scopes and dual skill",
			raw:    baseCfg(map[string]any{"forge-app": map[string]any{}, "proj-only": map[string]any{}, "dual-app": map[string]any{}}, nil),
			scope:  "",
			wantOK: true,
		},
		{
			id:      "project scope rejects global-only app",
			raw:     baseCfg(map[string]any{"forge-app": map[string]any{}, "glob-only": map[string]any{}}, nil),
			scope:   "project",
			wantOK:  false,
			wantSub: "does not allow project scope",
		},
		{
			id:      "global scope rejects omitted-scope project-only app",
			raw:     baseCfg(map[string]any{"forge-app": map[string]any{}, "proj-only": map[string]any{}}, nil),
			scope:   "global",
			wantOK:  false,
			wantSub: "does not allow global scope",
		},
		{
			id:     "global scope accepts global-only and dual apps",
			raw:    baseCfg(map[string]any{"forge-app": map[string]any{}, "glob-only": map[string]any{}, "dual-app": map[string]any{}}, nil),
			scope:  "global",
			wantOK: true,
		},
		{
			id:     "disabled app with disallowed scope passes after layer resolution",
			raw:    baseCfg(map[string]any{"forge-app": map[string]any{}, "glob-only": map[string]any{"enabled": false}}, nil),
			scope:  "project",
			wantOK: true,
		},
		{
			id: "role-disabled app with disallowed scope passes after layer resolution",
			raw: baseCfg(
				map[string]any{"forge-app": map[string]any{}, "glob-only": map[string]any{}},
				map[string]any{"guard": map[string]any{"enabled": false}},
			),
			scope:  "project",
			wantOK: true,
		},
		{
			id:      "invalid activation scope rejected",
			raw:     baseCfg(map[string]any{"forge-app": map[string]any{}}, nil),
			scope:   "local",
			wantOK:  false,
			wantSub: "activation scope",
		},
		{
			id:     "pure skill manifest combining executable role rejected",
			raw:    baseCfg(map[string]any{"forge-app": map[string]any{}, "bad-skill": map[string]any{}}, nil),
			scope:  "project",
			wantOK: false,
		},
		{
			id:     "manifest with local scope rejected",
			raw:    baseCfg(map[string]any{"forge-app": map[string]any{}, "bad-scope": map[string]any{}}, nil),
			scope:  "project",
			wantOK: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			cfg, err := ParseConfig(tc.raw, "/repo", ParseOptions{
				ActivationScope:   tc.scope,
				AppManifestLoader: loader,
			})
			if tc.wantOK {
				if err != nil {
					t.Fatalf("ParseConfig unexpected err: %v", err)
				}
				if len(cfg.Apps) == 0 {
					t.Fatalf("ParseConfig returned empty Apps")
				}
				return
			}
			if err == nil {
				t.Fatalf("ParseConfig succeeded, want error")
			}
			var ce *ConfigError
			if !errors.As(err, &ce) || ce.Code != "CONFIG_ERROR" {
				t.Fatalf("err = %T (%v), want *ConfigError(CONFIG_ERROR)", err, err)
			}
			if tc.wantSub != "" && !strings.Contains(ce.Message, tc.wantSub) {
				t.Errorf("error message %q does not contain %q", ce.Message, tc.wantSub)
			}
		})
	}
}
