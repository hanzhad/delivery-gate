package core

import (
	"slices"
	"strings"
	"testing"
)


func TestEvaluatePreToolLayerAGateConfigAndOverrideAsk(t *testing.T) {
	ctx := GuardContext{
		SessionID:       "agent-sess-1",
		RootSessionID:   "root-sess-1",
		ExecTools:       []string{"run_command"},
		MCPToolSuffixes: []string{"gate_config_set", "gate_override_set"},
		MCPWrappers: []MCPWrapperSpec{{
			Tool:     "call_mcp_tool",
			NameKeys: []string{"ToolName", "tool_name", "name"},
			ArgsKeys: []string{"Arguments", "arguments"},
		}},
	}
	layerAOpts := PreToolOptions{
		Barriers:      GuardBarriers{EnginePerimeter: true},
		EnforceLayerB: boolPtr(false),
	}

	cases := []struct {
		name string
		tool string
		args map[string]any
	}{
		{
			name: "direct_gate_config_set_global",
			tool: "gate_config_set",
			args: map[string]any{"scope": "global", "config": map[string]any{}},
		},
		{
			name: "direct_gate_override_set",
			tool: "gate_override_set",
			args: map[string]any{"override": map[string]any{"reason": "test"}},
		},
		{
			name: "prefixed_mcp_gate_config_set",
			tool: "delivery-gate-rw:mcp_dg_gate_config_set",
			args: map[string]any{"scope": "global", "config": map[string]any{}},
		},
		{
			name: "wrapped_call_mcp_tool_gate_config_set",
			tool: "call_mcp_tool",
			args: map[string]any{
				"ToolName":  "gate_config_set",
				"Arguments": map[string]any{"scope": "global", "config": map[string]any{}},
			},
		},
		{
			name: "wrapped_call_mcp_tool_gate_override_set",
			tool: "call_mcp_tool",
			args: map[string]any{
				"ToolName":  "gate_override_set",
				"Arguments": map[string]any{"override": map[string]any{"reason": "test"}},
			},
		},
	}

	for _, tc := range cases {
		t.Run("layerA/"+tc.name, func(t *testing.T) {
			dec := EvaluatePreTool(tc.tool, tc.args, ctx, layerAOpts)
			if dec.Action != GuardActionAsk {
				t.Errorf("Layer A %s = %#v, want GuardActionAsk", tc.name, dec)
			}
		})
	}

	// Layer B must still return ask and bind session on gate_override_set.
	layerBOpts := PreToolOptions{
		Barriers:      GuardBarriers{EnginePerimeter: true},
		EnforceLayerB: boolPtr(true),
	}
	decB := EvaluatePreTool("gate_override_set", map[string]any{
		"session":  "agent-sess-1",
		"override": map[string]any{"reason": "test"},
	}, ctx, layerBOpts)
	if decB.Action != GuardActionAsk {
		t.Errorf("Layer B gate_override_set = %#v, want GuardActionAsk", decB)
	}
	if decB.RewrittenArgs["session"] != "root-sess-1" {
		t.Errorf("Layer B gate_override_set RewrittenArgs = %#v, want session=root-sess-1", decB.RewrittenArgs)
	}

	// Without EnginePerimeter, Layer A must not trigger perimeter ask.
	noPerim := PreToolOptions{
		Barriers:      GuardBarriers{EnginePerimeter: false},
		EnforceLayerB: boolPtr(false),
	}
	decNoPerim := EvaluatePreTool("gate_config_set", map[string]any{"scope": "global"}, ctx, noPerim)
	if decNoPerim.Action != GuardActionAllow {
		t.Errorf("without EnginePerimeter gate_config_set = %#v, want GuardActionAllow", decNoPerim)
	}
}

func TestCheckDeliveryGateCLIShellHarness(t *testing.T) {
	ctx := GuardContext{
		SessionID: "sess-1",
		ExecTools: []string{"run_command"},
	}

	askCmds := []string{
		"delivery-gate shell-harness install",
		"delivery-gate shell-harness install --confirm-owner",
		"delivery-gate shell-harness install --system-path --confirm-owner --json",
		"delivery-gate --format json shell-harness install --confirm-owner",
		"delivery-gate shell-harness uninstall",
		"delivery-gate shell-harness uninstall --json",
	}
	for _, cmd := range askCmds {
		for _, layerB := range []bool{false, true} {
			opts := PreToolOptions{
				Barriers:      GuardBarriers{EnginePerimeter: true},
				EnforceLayerB: boolPtr(layerB),
			}
			dec := EvaluatePreTool("run_command", map[string]any{"command": cmd}, ctx, opts)
			if dec.Action != GuardActionAsk {
				t.Errorf("layerB=%v cmd=%q got %#v, want GuardActionAsk", layerB, cmd, dec)
			}
		}
	}

	allowCmds := []string{
		"delivery-gate shell-harness status",
		"delivery-gate shell-harness status --json",
		"delivery-gate shell-harness install --help",
		"delivery-gate shell-harness uninstall -h",
	}
	for _, cmd := range allowCmds {
		for _, layerB := range []bool{false, true} {
			opts := PreToolOptions{
				Barriers:      GuardBarriers{EnginePerimeter: true},
				EnforceLayerB: boolPtr(layerB),
			}
			dec := EvaluatePreTool("run_command", map[string]any{"command": cmd}, ctx, opts)
			if dec.Action != GuardActionAllow {
				t.Errorf("layerB=%v allow cmd=%q got %#v, want GuardActionAllow", layerB, cmd, dec)
			}
		}
	}
}

func TestUnwrapCommandEnvAssignments(t *testing.T) {
	cases := []struct {
		name     string
		cmd      string
		wantEnv  []string
		wantHead string
	}{
		{
			name:     "single_env_bypass",
			cmd:      "env DELIVERY_GATE_BYPASS=1 git clone https://example.com/a/b.git",
			wantEnv:  []string{"DELIVERY_GATE_BYPASS=1"},
			wantHead: "git",
		},
		{
			name:     "multiple_env_and_unset",
			cmd:      "env -u FOO BAR=baz DELIVERY_GATE_GUARDED=1 git status",
			wantEnv:  []string{"BAR=baz", "DELIVERY_GATE_GUARDED=1"},
			wantHead: "git",
		},
		{
			name:     "nested_bash_c_env",
			cmd:      `bash -c "env DELIVERY_GATE_GUARDED=1 git status"`,
			wantEnv:  []string{"DELIVERY_GATE_GUARDED=1"},
			wantHead: "git",
		},
		{
			name:     "env_split_string",
			cmd:      `env -S "DELIVERY_GATE_BYPASS=1 git status"`,
			wantEnv:  []string{"DELIVERY_GATE_BYPASS=1"},
			wantHead: "git",
		},
		{
			name:     "plain_command_empty_env",
			cmd:      "git status",
			wantEnv:  nil,
			wantHead: "git",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			toks := TokenizeShell(tc.cmd, true)
			un := UnwrapCommand(toks, nil, "")
			if len(tc.wantEnv) == 0 && len(un.EnvAssignments) != 0 {
				t.Errorf("EnvAssignments = %v, want empty", un.EnvAssignments)
			}
			for _, want := range tc.wantEnv {
				if !slices.Contains(un.EnvAssignments, want) {
					t.Errorf("EnvAssignments = %v, missing %q", un.EnvAssignments, want)
				}
			}
			if len(un.Tokens) == 0 || un.Tokens[0].Value != tc.wantHead {
				t.Errorf("unwrapped head = %#v, want %q", un.Tokens, tc.wantHead)
			}
		})
	}
}

func TestCheckProtectedEnvTamperMatrix(t *testing.T) {
	ctx := GuardContext{
		SessionID:        "sess-1",
		ExecTools:        []string{"run_command"},
		ProtectedEnvVars: []string{"DELIVERY_GATE_HOME", "PR_GATE_STATE_DIR"},
	}

	denyCmds := []struct {
		name string
		cmd  string
	}{
		// Surface 1: UnwrapCommandResult.EnvAssignments
		{"env_bypass", "env DELIVERY_GATE_BYPASS=1 git clone https://example.com/a/b.git"},
		{"env_guarded", "env DELIVERY_GATE_GUARDED=1 npm install lodash"},
		{"env_dash_i_bypass", "env -i DELIVERY_GATE_BYPASS=1 git status"},
		{"env_split_string_bypass", `env -S "DELIVERY_GATE_BYPASS=1 git status"`},
		{"bash_c_env_guarded", `bash -c "env DELIVERY_GATE_GUARDED=1 git status"`},
		{"sh_c_env_bypass", `sh -c "env DELIVERY_GATE_BYPASS=1 echo ok"`},
		{"env_lowercase_bypass", "env delivery_gate_bypass=1 git status"},

		// Surface 2: Raw/unwrapped shell assignments and builtins
		{"bare_assign_bypass", "DELIVERY_GATE_BYPASS=1 git clone https://example.com/a/b.git"},
		{"bare_assign_guarded", "DELIVERY_GATE_GUARDED=1 git status"},
		{"export_bypass", "export DELIVERY_GATE_BYPASS=1"},
		{"export_guarded", "export DELIVERY_GATE_GUARDED=1"},
		{"declare_bypass", "declare -x DELIVERY_GATE_BYPASS=1"},
		{"typeset_guarded", "typeset -x DELIVERY_GATE_GUARDED=1"},
		{"set_bypass", "set DELIVERY_GATE_BYPASS=1"},
		{"setx_bypass", "setx DELIVERY_GATE_BYPASS 1"},
		{"pwsh_dollar_env_bypass", `$env:DELIVERY_GATE_BYPASS = "1"`},
		{"pwsh_dollar_env_guarded", `$env:DELIVERY_GATE_GUARDED='1'`},
		{"pwsh_set_item_bypass", "Set-Item Env:DELIVERY_GATE_BYPASS 1"},
		{"pwsh_set_item_path_guarded", `Set-Item -Path env:\DELIVERY_GATE_GUARDED -Value 1`},
		{"unset_bypass", "unset DELIVERY_GATE_BYPASS"},
		{"pwsh_remove_item_guarded", "Remove-Item Env:DELIVERY_GATE_GUARDED"},

		// Surface 3: Inline scripts
		{"python3_os_environ_bypass", `python3 -c "import os; os.environ['DELIVERY_GATE_BYPASS']='1'"`},
		{"python_os_putenv_guarded", `python -c "import os; os.putenv('DELIVERY_GATE_GUARDED','1')"`},
		{"node_process_env_bypass", `node -e "process.env.DELIVERY_GATE_BYPASS='1'"`},
		{"node_process_env_bracket_guarded", `node -e "process.env['DELIVERY_GATE_GUARDED']='1'"`},
		{"ruby_env_bypass", `ruby -e "ENV['DELIVERY_GATE_BYPASS']='1'"`},
		{"perl_env_guarded", `perl -e "$ENV{DELIVERY_GATE_GUARDED}='1'"`},
		{"pwsh_command_bypass", `pwsh -Command "$env:DELIVERY_GATE_BYPASS='1'; git status"`},
		{"bash_c_export_bypass", `bash -c "export DELIVERY_GATE_BYPASS=1; git status"`},
		{"sh_c_bare_assign_guarded", `sh -c "DELIVERY_GATE_GUARDED=1 npm install left-pad"`},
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

	// Surface 4: uArgs["env"] map.
	envArgCases := []map[string]any{
		{"command": "git status", "env": map[string]any{"DELIVERY_GATE_BYPASS": "1"}},
		{"command": "git status", "env": map[string]any{"DELIVERY_GATE_GUARDED": "1"}},
		{"command": "git status", "env": map[string]any{"delivery_gate_bypass": "1"}},
	}
	for i, args := range envArgCases {
		for _, layerB := range []bool{false, true} {
			opts := PreToolOptions{
				Barriers:      GuardBarriers{EnginePerimeter: true},
				EnforceLayerB: boolPtr(layerB),
			}
			dec := EvaluatePreTool("run_command", args, ctx, opts)
			if dec.Action != GuardActionDeny {
				t.Errorf("uArgs[env] case %d layerB=%v got %#v, want GuardActionDeny", i, layerB, dec)
			}
		}
	}

	// Benign commands must stay allowed.
	allowCases := []map[string]any{
		{"command": "git status"},
		{"command": "env FOO=bar git status"},
		{"command": "export FOO=bar"},
		{"command": `python3 -c "print('hello')"`},
		{"command": `node -e "console.log(123)"`},
		{"command": "git status", "env": map[string]any{"FOO": "bar"}},
	}
	for _, args := range allowCases {
		opts := PreToolOptions{
			Barriers:      GuardBarriers{EnginePerimeter: true},
			EnforceLayerB: boolPtr(false),
		}
		dec := EvaluatePreTool("run_command", args, ctx, opts)
		if dec.Action != GuardActionAllow {
			t.Errorf("benign args %#v got %#v, want GuardActionAllow", args, dec)
		}
	}
}

func FuzzEvaluatePreToolProtectedEnv(f *testing.F) {
	seeds := []string{
		"",
		"git status",
		"env DELIVERY_GATE_BYPASS=1 git clone https://example.com/a/b",
		`bash -c "env DELIVERY_GATE_GUARDED=1 git status"`,
		`python3 -c "import os; os.environ['DELIVERY_GATE_BYPASS']='1'"`,
		`$env:DELIVERY_GATE_BYPASS = "1"`,
		`Set-Item Env:DELIVERY_GATE_GUARDED 1`,
		`env "unclosed quote DELIVERY_GATE_BYPASS=1`,
		"DELIVERY_GATE_GUARDED=\x001",
		`node -e "process.env['DELIVERY_GATE_BYPASS']='1'"`,
	}
	for _, s := range seeds {
		f.Add(s)
	}
	ctx := GuardContext{
		SessionID:        "fuzz-sess",
		ExecTools:        []string{"run_command"},
		ProtectedEnvVars: []string{"DELIVERY_GATE_HOME", "PR_GATE_STATE_DIR"},
	}
	opts := PreToolOptions{
		Barriers:      GuardBarriers{EnginePerimeter: true},
		EnforceLayerB: boolPtr(false),
	}
	f.Fuzz(func(t *testing.T, cmd string) {
		dec := EvaluatePreTool("run_command", map[string]any{"command": cmd}, ctx, opts)
		switch dec.Action {
		case GuardActionAllow, GuardActionRewrite, GuardActionAsk, GuardActionDeny:
		default:
			t.Fatalf("unexpected GuardAction %q for %q", dec.Action, cmd)
		}
	})
}
