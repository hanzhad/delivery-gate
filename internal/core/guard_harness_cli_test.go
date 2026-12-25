package core

import "testing"

func TestCheckDeliveryGateCLIGenericHarnessCommands(t *testing.T) {
	cases := []struct {
		name       string
		cmd        string
		wantAction GuardAction
	}{
		{name: "harness install asks", cmd: "delivery-gate harness install", wantAction: GuardActionAsk},
		{name: "harness install with flag asks", cmd: "delivery-gate harness install --harness my-harness --json", wantAction: GuardActionAsk},
		{name: "harness uninstall asks", cmd: "delivery-gate harness uninstall", wantAction: GuardActionAsk},
		{name: "harness uninstall with flag asks", cmd: "delivery-gate harness uninstall --harness my-harness", wantAction: GuardActionAsk},
		{name: "harness status allowed", cmd: "delivery-gate harness status --harness my-harness --json", wantAction: GuardActionAllow},
		{name: "harness transcript allowed", cmd: "delivery-gate harness transcript --harness my-harness --session-id s1", wantAction: GuardActionAllow},
		{name: "harness install help allowed", cmd: "delivery-gate harness install --help", wantAction: GuardActionAllow},
		{name: "legacy shell-harness install no longer special-cased", cmd: "delivery-gate shell-harness install", wantAction: GuardActionAllow},
		{name: "legacy shell-harness uninstall no longer special-cased", cmd: "delivery-gate shell-harness uninstall", wantAction: GuardActionAllow},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec := EvaluatePreTool("Bash", map[string]any{"command": tc.cmd}, GuardContext{
				ExecTools: []string{"Bash"},
			}, PreToolOptions{Barriers: GuardBarriers{EnginePerimeter: true}})
			if dec.Action != tc.wantAction {
				t.Fatalf("EvaluatePreTool(%q) = %q (%s), want %q", tc.cmd, dec.Action, dec.Reason, tc.wantAction)
			}
		})
	}
}
