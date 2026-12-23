package core

import "testing"

func TestGuardRequiresAskForUpgradeCommands(t *testing.T) {
	ctx := GuardContext{
		ExecTools: []string{"run_command"},
	}
	opts := PreToolOptions{
		Barriers: GuardBarriers{EnginePerimeter: true},
	}
	askCmds := []string{
		"delivery-gate upgrade",
		"delivery-gate upgrade --binary-only",
		"delivery-gate upgrade --json",
	}
	for _, cmd := range askCmds {
		dec := EvaluatePreTool("run_command", map[string]any{"CommandLine": cmd}, ctx, opts)
		if dec.Action != GuardActionAsk {
			t.Errorf("command %q: got action %q (%q), want %q", cmd, dec.Action, dec.Reason, GuardActionAsk)
		}
	}

	allowCmds := []string{
		"delivery-gate upgrade --help",
		"delivery-gate upgrade --check",
	}
	for _, cmd := range allowCmds {
		allowDec := EvaluatePreTool("run_command", map[string]any{"CommandLine": cmd}, ctx, opts)
		if allowDec.Action != GuardActionAllow {
			t.Errorf("%s: got action %q (%q), want %q", cmd, allowDec.Action, allowDec.Reason, GuardActionAllow)
		}
	}
}
