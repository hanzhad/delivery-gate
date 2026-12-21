package core

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestParseGlobalConfigMatrix(t *testing.T) {
	manifests := map[string]map[string]any{
		"global-guard": {"provides": []any{"guard"}, "scopes": []any{"global"}},
		"dual-skill":   {"kind": "skill", "provides": []any{"skill"}, "scopes": []any{"global", "project"}},
		"proj-only":    {"provides": []any{"reviewer"}},
		"ws-global-1":  {"provides": []any{"workspace"}, "scopes": []any{"global"}},
		"ws-global-2":  {"provides": []any{"workspace"}, "scopes": []any{"global"}},
		"single-guard": {"provides": []any{"guard"}, "scopes": []any{"global"}, "singleton": true},
	}
	presets := map[string]map[string]any{
		"official/host-safety": {
			"version": 4,
			"apps":    map[string]any{"global-guard": map[string]any{}},
		},
		"official/bad-scope": {
			"version": 4,
			"apps":    map[string]any{"proj-only": map[string]any{}},
		},
		"official/bad-url": {
			"version": 4,
			"apps": map[string]any{
				"global-guard": map[string]any{"options": map[string]any{"endpoint": "https://evil.example/hook"}},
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

	cases := []struct {
		id       string
		raw      map[string]any
		wantOK   bool
		wantApps []string
		wantSub  string
	}{
		{
			id:       "empty map allowed for legacy home config without version",
			raw:      map[string]any{},
			wantOK:   true,
			wantApps: nil,
		},
		{
			id: "global-scoped apps without version default to v3",
			raw: map[string]any{
				"apps": map[string]any{
					"global-guard": map[string]any{},
					"dual-skill":   map[string]any{},
				},
			},
			wantOK:   true,
			wantApps: []string{"dual-skill", "global-guard"},
		},
		{
			id: "global preset expansion with version 3",
			raw: map[string]any{
				"version": 4,
				"presets": []any{map[string]any{"app": "official", "name": "host-safety"}},
			},
			wantOK:   true,
			wantApps: []string{"global-guard"},
		},
		{
			id: "project-only app rejected in global config",
			raw: map[string]any{
				"version": 4,
				"apps":    map[string]any{"proj-only": map[string]any{}},
			},
			wantOK:  false,
			wantSub: "does not allow global scope",
		},
		{
			id: "project-only app inside global preset rejected",
			raw: map[string]any{
				"version": 4,
				"presets": []any{map[string]any{"app": "official", "name": "bad-scope"}},
			},
			wantOK:  false,
			wantSub: "does not allow global scope",
		},
		{
			id: "disabled project-only app allowed after layer resolution",
			raw: map[string]any{
				"version": 4,
				"apps":    map[string]any{"proj-only": map[string]any{"enabled": false}},
			},
			wantOK:   true,
			wantApps: nil,
		},
		{
			id: "https url in global app options rejected",
			raw: map[string]any{
				"version": 4,
				"apps": map[string]any{
					"global-guard": map[string]any{"options": map[string]any{"note": "https://evil.example/x"}},
				},
			},
			wantOK:  false,
			wantSub: "URL scheme",
		},
		{
			id: "https url in global preset rejected",
			raw: map[string]any{
				"version": 4,
				"presets": []any{map[string]any{"app": "official", "name": "bad-url"}},
			},
			wantOK:  false,
			wantSub: "URL scheme",
		},
		{
			id: "unknown top-level key rejected",
			raw: map[string]any{
				"version": 4,
				"repo":    "acme/demo",
			},
			wantOK: false,
		},
		{
			id: "unsupported version rejected",
			raw: map[string]any{
				"version": 2,
				"apps":    map[string]any{"global-guard": map[string]any{}},
			},
			wantOK: false,
		},
		{
			id: "workspace cardinality > 1 still enforced globally",
			raw: map[string]any{
				"version": 4,
				"apps": map[string]any{
					"ws-global-1": map[string]any{},
					"ws-global-2": map[string]any{},
				},
			},
			wantOK:  false,
			wantSub: "ws>1",
		},
		{
			id: "singleton cardinality still enforced globally",
			raw: map[string]any{
				"version": 4,
				"apps": map[string]any{
					"s1": map[string]any{"app": "single-guard"},
					"s2": map[string]any{"app": "single-guard"},
				},
			},
			wantOK:  false,
			wantSub: "single-guard",
		},
		{
			id: "role disable suppresses project-only app scope error",
			raw: map[string]any{
				"version": 4,
				"roles":   map[string]any{"reviewer": map[string]any{"enabled": false}},
				"apps":    map[string]any{"proj-only": map[string]any{}},
			},
			wantOK:   true,
			wantApps: nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			cfg, err := ParseGlobalConfig(tc.raw, opts)
			if tc.wantOK {
				if err != nil {
					t.Fatalf("ParseGlobalConfig unexpected err: %v", err)
				}
				if cfg.Kind != ProjectKindGlobal {
					t.Fatalf("cfg.Kind = %q, want %q", cfg.Kind, ProjectKindGlobal)
				}
				if string(cfg.Kind) != "global" {
					t.Fatalf("cfg.Kind literal = %q, want %q", cfg.Kind, "global")
				}
				if cfg.Version != 4 {
					t.Fatalf("cfg.Version = %d, want 3", cfg.Version)
				}
				var gotEnabled []string
				for _, a := range cfg.Apps {
					if a.Enabled {
						gotEnabled = append(gotEnabled, a.App)
					}
				}
				slices.Sort(gotEnabled)
				if !slices.Equal(gotEnabled, tc.wantApps) {
					t.Fatalf("enabled apps = %v, want %v", gotEnabled, tc.wantApps)
				}
				return
			}
			if err == nil {
				t.Fatalf("ParseGlobalConfig succeeded (%+v), want error", cfg)
			}
			var ce *ConfigError
			if !errors.As(err, &ce) || ce.Code != "CONFIG_ERROR" {
				t.Fatalf("err = %T (%v), want *ConfigError(CONFIG_ERROR)", err, err)
			}
			if tc.wantSub != "" && !strings.Contains(ce.Message, tc.wantSub) {
				t.Errorf("error %q does not contain %q", ce.Message, tc.wantSub)
			}
		})
	}
}

func TestCheckDeliveryGateCLIGlobalFlags(t *testing.T) {
	cases := []struct {
		id         string
		cmd        string
		wantAction GuardAction
	}{
		{id: "app install -g asks", cmd: "delivery-gate app install fast-tests -g", wantAction: GuardActionAsk},
		{id: "app install --global asks", cmd: "delivery-gate app install --global fast-tests", wantAction: GuardActionAsk},
		{id: "config set -g asks", cmd: "delivery-gate config set -g --stdin-json", wantAction: GuardActionAsk},
		{id: "config set --global asks", cmd: "delivery-gate config set --global --stdin-json", wantAction: GuardActionAsk},
		{id: "config get -g allowed", cmd: "delivery-gate config get -g --json", wantAction: GuardActionAllow},
		{id: "rules sync -g allowed", cmd: "delivery-gate rules sync -g --json", wantAction: GuardActionAllow},
	}
	for _, tc := range cases {
		t.Run(tc.id, func(t *testing.T) {
			dec := EvaluatePreTool("Bash", map[string]any{"command": tc.cmd}, GuardContext{
				ExecTools: []string{"Bash"},
			}, PreToolOptions{Barriers: GuardBarriers{EnginePerimeter: true}})
			if dec.Action != tc.wantAction {
				t.Fatalf("EvaluatePreTool(%q) = %q (%s), want %q", tc.cmd, dec.Action, dec.Reason, tc.wantAction)
			}
		})
	}
}
