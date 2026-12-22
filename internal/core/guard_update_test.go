package core

import "testing"

func TestGuardRequiresAskForUpdateCommands(t *testing.T) {
	ctx := GuardContext{
		ExecTools: []string{"run_command"},
	}
	opts := PreToolOptions{
		Barriers: GuardBarriers{EnginePerimeter: true},
	}
	askCmds := []string{
		"delivery-gate update",
		"delivery-gate update --json",
		"delivery-gate update --offline",
		"delivery-gate app update",
		"delivery-gate preset update",
	}
	for _, cmd := range askCmds {
		dec := EvaluatePreTool("run_command", map[string]any{"CommandLine": cmd}, ctx, opts)
		if dec.Action != GuardActionAsk {
			t.Errorf("command %q: got action %q (%q), want %q", cmd, dec.Action, dec.Reason, GuardActionAsk)
		}
	}

	allowDec := EvaluatePreTool("run_command", map[string]any{"CommandLine": "delivery-gate update --help"}, ctx, opts)
	if allowDec.Action != GuardActionAllow {
		t.Errorf("delivery-gate update --help: got action %q (%q), want %q", allowDec.Action, allowDec.Reason, GuardActionAllow)
	}
}

func TestPresetKeysAndValidationForRequiresApps(t *testing.T) {
	if !PresetKeys["requires_apps"] {
		t.Fatalf("PresetKeys missing requires_apps")
	}
	valid := map[string]any{
		"version":       ConfigVersion,
		"requires_apps": []any{"skill-a", "hook-b"},
	}
	if err := ValidatePresetUntrustedFields(valid, "CONFIG_ERROR", nil); err != nil {
		t.Fatalf("valid preset requires_apps rejected: %v", err)
	}

	badCases := []struct {
		name string
		val  any
	}{
		{name: "not a list", val: "skill-a"},
		{name: "traversal ident", val: []any{"../evil"}},
		{name: "empty ident", val: []any{""}},
		{name: "non-string item", val: []any{123}},
	}
	for _, tc := range badCases {
		m := map[string]any{
			"version":       ConfigVersion,
			"requires_apps": tc.val,
		}
		if err := ValidatePresetUntrustedFields(m, "CONFIG_ERROR", nil); err == nil {
			t.Errorf("case %s: expected error for requires_apps=%#v, got nil", tc.name, tc.val)
		}
	}

	nonPreset := map[string]any{
		"version":       ConfigVersion,
		"requires_apps": []any{"skill-a"},
	}
	if err := ValidateUntrustedFields(nonPreset, "CONFIG_ERROR", nil); err == nil {
		t.Errorf("expected repo config requires_apps to be rejected")
	}
}
