package core

import (
	"strings"
	"testing"
)

func TestCheckProtectedEnvTamperLeadingAssignments(t *testing.T) {
	ctx := GuardContext{
		SessionID: "sess-1",
		ExecTools: []string{"run_command"},
	}

	denyCmds := []struct {
		name string
		cmd  string
	}{
		{"prefixed_bare_assign_bypass", "FOO=1 DELIVERY_GATE_BYPASS=1 git status"},
		{"multi_prefixed_assign_guarded", "FOO=1 BAR=2 DELIVERY_GATE_GUARDED=1 git status"},
		{"prefixed_export_bypass", "FOO=1 export DELIVERY_GATE_BYPASS=1"},
		{"prefixed_python3_inline_bypass", `FOO=1 python3 -c "import os; os.environ['DELIVERY_GATE_BYPASS']='1'"`},
		{"prefixed_node_inline_guarded", `FOO=1 node -e "process.env.DELIVERY_GATE_GUARDED='1'"`},
	}

	for _, tc := range denyCmds {
		for _, layerB := range []bool{false, true} {
			t.Run(tc.name, func(t *testing.T) {
				opts := PreToolOptions{
					Barriers:      GuardBarriers{EnginePerimeter: true},
					EnforceLayerB: boolPtr(layerB),
				}
				dec := EvaluatePreTool("run_command", map[string]any{"command": tc.cmd}, ctx, opts)
				if dec.Action != GuardActionDeny {
					t.Errorf("layerB=%v cmd=%q got %#v, want GuardActionDeny", layerB, tc.cmd, dec)
				}
				if !strings.Contains(strings.ToUpper(dec.Reason), "DELIVERY_GATE_") {
					t.Errorf("layerB=%v cmd=%q reason=%q should name protected env var", layerB, tc.cmd, dec.Reason)
				}
			})
		}
	}

	opts := PreToolOptions{
		Barriers:      GuardBarriers{EnginePerimeter: true},
		EnforceLayerB: boolPtr(false),
	}
	benign := EvaluatePreTool("run_command", map[string]any{"command": "FOO=1 git status"}, ctx, opts)
	if benign.Action != GuardActionAllow {
		t.Errorf("benign FOO=1 git status got %#v, want GuardActionAllow", benign)
	}
}
