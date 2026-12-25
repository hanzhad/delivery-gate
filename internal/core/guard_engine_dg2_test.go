package core

import (
	"strings"
	"testing"
)

func TestCheckDeliveryGateCLIConfigTrustAppendAsk(t *testing.T) {
	ctx := GuardContext{
		SessionID: "sess-dg2",
		ExecTools: []string{"run_command"},
	}
	opts := PreToolOptions{
		Barriers: GuardBarriers{EnginePerimeter: true},
	}
	askCmds := []string{
		"delivery-gate config trust-append --global --app demo --key trusted_items --value foo",
		"delivery-gate config trust-append -g --app demo --key allowlist --value bar",
		"delivery-gate config trust-append --app demo --key trusted_items --value foo --json",
	}
	for _, cmd := range askCmds {
		dec := EvaluatePreTool("run_command", map[string]any{"command": cmd}, ctx, opts)
		if dec.Action != GuardActionAsk {
			t.Errorf("%q -> action=%q (reason=%q), want %q", cmd, dec.Action, dec.Reason, GuardActionAsk)
		}
		if !strings.Contains(dec.Reason, "config trust-append") {
			t.Errorf("%q -> reason=%q, want substring %q", cmd, dec.Reason, "config trust-append")
		}
	}

	helpDec := EvaluatePreTool("run_command", map[string]any{"command": "delivery-gate config trust-append --help"}, ctx, opts)
	if helpDec.Action != GuardActionAllow {
		t.Errorf("help command -> %#v, want allow", helpDec)
	}
}