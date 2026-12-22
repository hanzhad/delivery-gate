package core

import (
	"slices"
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
		{"attached_sh_c_bypass", `sh -c"export DELIVERY_GATE_BYPASS=1"`},
		{"attached_python3_c_bypass", `python3 -c"import os; os.environ['DELIVERY_GATE_BYPASS']='1'"`},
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

func TestMCPConfigSchemasOptionalProjectRoot(t *testing.T) {
	findReq := func(mode ToolMode, name string) []string {
		for _, tool := range builtInMCPTools(mode) {
			if tool["name"] == name {
				schema, _ := tool["inputSchema"].(map[string]any)
				req, _ := schema["required"].([]string)
				return req
			}
		}
		t.Fatalf("tool %s not found in mode %s", name, mode)
		return nil
	}

	getReq := findReq(ToolModeRO, "gate_config_get")
	if slices.Contains(getReq, "project_root") {
		t.Errorf("gate_config_get required = %v, must not require project_root", getReq)
	}

	setReq := findReq(ToolModeRW, "gate_config_set")
	if slices.Contains(setReq, "project_root") {
		t.Errorf("gate_config_set required = %v, must not require project_root", setReq)
	}
	if !slices.Contains(setReq, "config") {
		t.Errorf("gate_config_set required = %v, must still require config", setReq)
	}
}
