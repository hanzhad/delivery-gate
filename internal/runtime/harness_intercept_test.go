package runtime

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/hanzhad/delivery-gate/internal/core"
)

func TestValidateAppManifestHarnessIntercept(t *testing.T) {
	valid := map[string]any{
		"name":     "sample-guard",
		"provides": []any{"guard"},
		"harness": map[string]any{
			"intercept": []any{"cargo", "go-tool", "my.cli", "tool_1", "g++"},
		},
	}
	if _, err := ValidateAppManifest(valid, "sample-guard"); err != nil {
		t.Fatalf("expected valid harness.intercept manifest, got error: %v", err)
	}

	emptyHarness := map[string]any{
		"name":     "sample-guard",
		"provides": []any{"guard"},
		"harness":  map[string]any{},
	}
	if _, err := ValidateAppManifest(emptyHarness, "sample-guard"); err != nil {
		t.Fatalf("expected valid empty harness object, got error: %v", err)
	}

	badCases := []struct {
		name    string
		harness any
	}{
		{"non_object_harness", "invalid"},
		{"unknown_key", map[string]any{"unknown": []any{"foo"}}},
		{"non_array_intercept", map[string]any{"intercept": "foo"}},
		{"non_string_element", map[string]any{"intercept": []any{123}}},
		{"empty_name", map[string]any{"intercept": []any{""}}},
		{"leading_space", map[string]any{"intercept": []any{" foo"}}},
		{"trailing_space", map[string]any{"intercept": []any{"foo "}}},
		{"internal_space", map[string]any{"intercept": []any{"my tool"}}},
		{"tab_char", map[string]any{"intercept": []any{"my\ttool"}}},
		{"forward_slash", map[string]any{"intercept": []any{"bin/tool"}}},
		{"backslash", map[string]any{"intercept": []any{`bin\tool`}}},
		{"dot_traversal", map[string]any{"intercept": []any{"."}}},
		{"dotdot_traversal", map[string]any{"intercept": []any{".."}}},
		{"nul_byte", map[string]any{"intercept": []any{"foo\x00bar"}}},
		{"leading_dash", map[string]any{"intercept": []any{"-foo"}}},
		{"duplicate_exact", map[string]any{"intercept": []any{"cargo", "cargo"}}},
		{"duplicate_case_insensitive", map[string]any{"intercept": []any{"Cargo", "cargo"}}},
	}

	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			mf := map[string]any{
				"name":     "sample-guard",
				"provides": []any{"guard"},
				"harness":  tc.harness,
			}
			_, err := ValidateAppManifest(mf, "sample-guard")
			if err == nil {
				t.Fatalf("expected error for case %s (%#v), got nil", tc.name, tc.harness)
			}
			var te *TrustError
			if !errors.As(err, &te) || te.Code != "TRUST_ERROR" {
				t.Fatalf("expected TRUST_ERROR for case %s, got: %T %v", tc.name, err, err)
			}
		})
	}
}

func TestCollectDeclarativeHarnessIntercepts(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("mkdir home: %v", err)
	}
	lockApps := map[string]any{}
	installLockedTestApp(t, home, "alpha-guard", map[string]any{
		"name": "alpha-guard", "api_version": 1, "kind": "script", "provides": []any{"guard"}, "scopes": []any{"global"},
		"harness": map[string]any{"intercept": []any{"unzip", "tar"}},
	}, lockApps)
	installLockedTestApp(t, home, "beta-guard", map[string]any{
		"name": "beta-guard", "api_version": 1, "kind": "script", "provides": []any{"guard"}, "scopes": []any{"global"},
		"harness": map[string]any{"intercept": []any{"TAR", "7z"}},
	}, lockApps)
	installLockedTestApp(t, home, "gamma-hook", map[string]any{
		"name": "gamma-hook", "api_version": 1, "kind": "script", "provides": []any{"hooks"},
		"harness": map[string]any{"intercept": []any{"ignored-hook-tool"}},
	}, lockApps)
	writeTestLockfile(t, home, lockApps)

	noSubprocess := func(_, appName string) (ResolvedApp, error) {
		t.Fatalf("CollectDeclarativeHarnessIntercepts unexpectedly launched subprocess for %s", appName)
		return ResolvedApp{}, errors.New("unexpected subprocess")
	}

	reg := NewAppRegistry(AppRegistryOptions{
		HomeDir:   home,
		GuardOnly: true,
		Resolver:  noSubprocess,
		Apps: []core.AppBinding{
			{App: "alpha-guard", Enabled: true, Provides: []string{"guard"}},
			{App: "beta-guard", Enabled: true, Provides: []string{"guard"}},
			{App: "gamma-hook", Enabled: true, Provides: []string{"hooks"}},
		},
	})
	defer reg.Close()

	got, err := reg.CollectDeclarativeHarnessIntercepts()
	if err != nil {
		t.Fatalf("CollectDeclarativeHarnessIntercepts failed: %v", err)
	}
	want := []string{"7z", "tar", "unzip"}
	if !slices.Equal(got, want) {
		t.Fatalf("CollectDeclarativeHarnessIntercepts() = %v, want %v", got, want)
	}

	emptyHome := t.TempDir()
	emptyGot, err := DiscoverGlobalHarnessIntercepts(emptyHome)
	if err != nil {
		t.Fatalf("DiscoverGlobalHarnessIntercepts(empty) failed: %v", err)
	}
	if len(emptyGot) != 0 {
		t.Fatalf("DiscoverGlobalHarnessIntercepts(empty) = %v, want empty", emptyGot)
	}

	globalCfg := map[string]any{
		"version": 4,
		"apps": map[string]any{
			"alpha-guard": map[string]any{"enabled": true},
			"beta-guard":  map[string]any{"enabled": true},
		},
	}
	rawCfg, _ := json.MarshalIndent(globalCfg, "", "  ")
	if err := os.WriteFile(filepath.Join(home, "config.json"), rawCfg, 0o600); err != nil {
		t.Fatalf("write config.json: %v", err)
	}
	discGot, err := DiscoverGlobalHarnessIntercepts(home)
	if err != nil {
		t.Fatalf("DiscoverGlobalHarnessIntercepts(home) failed: %v", err)
	}
	if !slices.Equal(discGot, want) {
		t.Fatalf("DiscoverGlobalHarnessIntercepts(home) = %v, want %v", discGot, want)
	}
}
