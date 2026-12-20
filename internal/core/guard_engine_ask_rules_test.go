package core

import (
	"regexp"
	"strings"
	"testing"
)

func TestEvaluatePreToolAskRulesExecOnlyMatrix(t *testing.T) {
	nodeRe := regexp.MustCompile(`(?i)\b(?:node|npm|npx|pnpm|yarn)\b`)
	alphaRe := regexp.MustCompile(`alpha`)
	betaRe := regexp.MustCompile(`beta`)
	noLayerB := false

	baseCtx := GuardContext{
		SessionID:     "sess-1",
		ExecTools:     []string{"run_command", "Bash", "Shell"},
		MutatingTools: []string{"write_file", "edit_file"},
		ReadOnlyTools: []string{"read_file"},
	}

	cases := []struct {
		name           string
		tool           string
		args           map[string]any
		rules          []AskRule
		wantAction     GuardAction
		wantReasonPart string
	}{
		{
			name: "exec_only true matches run_command directly",
			tool: "run_command",
			args: map[string]any{"CommandLine": "node -v"},
			rules: []AskRule{{
				Name: "no-node", Regex: nodeRe, Action: GuardActionDeny,
				Reason: "use devcontainer", ExecOnly: true,
			}},
			wantAction:     GuardActionDeny,
			wantReasonPart: "use devcontainer",
		},
		{
			name: "exec_only true matches Bash with unwrapped env segment",
			tool: "Bash",
			args: map[string]any{"command": "env node -v"},
			rules: []AskRule{{
				Name: "no-node", Regex: nodeRe, Action: GuardActionDeny,
				Reason: "host node blocked", ExecOnly: true,
			}},
			wantAction:     GuardActionDeny,
			wantReasonPart: "host node blocked",
		},
		{
			name: "exec_only true matches Shell with unwrapped sh -c segment",
			tool: "Shell",
			args: map[string]any{"command": `sh -c "npm test"`},
			rules: []AskRule{{
				Name: "no-node", Regex: nodeRe, Action: GuardActionDeny,
				Reason: "host npm blocked", ExecOnly: true,
			}},
			wantAction:     GuardActionDeny,
			wantReasonPart: "host npm blocked",
		},
		{
			name: "exec_only true ignores write_file content containing npm",
			tool: "write_file",
			args: map[string]any{"Path": "notes.md", "Content": "npm install"},
			rules: []AskRule{{
				Name: "no-node", Regex: nodeRe, Action: GuardActionDeny,
				Reason: "use devcontainer", ExecOnly: true,
			}},
			wantAction: GuardActionAllow,
		},
		{
			name: "exec_only true ignores edit_file replacement containing npx",
			tool: "edit_file",
			args: map[string]any{"Path": "Makefile", "Replacement": "npx vitest"},
			rules: []AskRule{{
				Name: "no-node", Regex: nodeRe, Action: GuardActionDeny,
				Reason: "use devcontainer", ExecOnly: true,
			}},
			wantAction: GuardActionAllow,
		},
		{
			name: "exec_only true ignores read_file path containing npm",
			tool: "read_file",
			args: map[string]any{"Path": "npm/package.json"},
			rules: []AskRule{{
				Name: "no-node", Regex: nodeRe, Action: GuardActionDeny,
				Reason: "use devcontainer", ExecOnly: true,
			}},
			wantAction: GuardActionAllow,
		},
		{
			name: "exec_only true ignores non-exec tool even with command key",
			tool: "write_file",
			args: map[string]any{"Path": "a.txt", "command": "npm test"},
			rules: []AskRule{{
				Name: "no-node", Regex: nodeRe, Action: GuardActionDeny,
				Reason: "use devcontainer", ExecOnly: true,
			}},
			wantAction: GuardActionAllow,
		},
		{
			name: "exec_only true ignores exec tool with empty views",
			tool: "run_command",
			args: map[string]any{},
			rules: []AskRule{{
				Name: "no-node", Regex: nodeRe, Action: GuardActionDeny,
				Reason: "use devcontainer", ExecOnly: true,
			}},
			wantAction: GuardActionAllow,
		},
		{
			name: "exec_only false matches write_file string leaves",
			tool: "write_file",
			args: map[string]any{"Path": "notes.md", "Content": "npm install"},
			rules: []AskRule{{
				Name: "ask-npm", Regex: nodeRe, Action: GuardActionAsk,
				Reason: "confirm npm", ExecOnly: false,
			}},
			wantAction:     GuardActionAsk,
			wantReasonPart: "confirm npm",
		},
		{
			name: "exec_only false matches unwrapped command views when present",
			tool: "run_command",
			args: map[string]any{"CommandLine": "env npm test"},
			rules: []AskRule{{
				Name: "ask-npm", Regex: nodeRe, Action: GuardActionAsk,
				Reason: "confirm npm exec", ExecOnly: false,
			}},
			wantAction:     GuardActionAsk,
			wantReasonPart: "confirm npm exec",
		},
		{
			name: "exec_only false uses deterministic sorted-key leaf order and max severity",
			tool: "write_file",
			args: map[string]any{"z": "beta", "a": "alpha"},
			rules: []AskRule{
				{Name: "r-alpha", Regex: alphaRe, Action: GuardActionAsk, Reason: "matched-alpha"},
				{Name: "r-beta", Regex: betaRe, Action: GuardActionDeny, Reason: "matched-beta"},
			},
			wantAction:     GuardActionDeny,
			wantReasonPart: "matched-beta",
		},
		{
			name: "tools filter restricts rule to matching tool",
			tool: "Shell",
			args: map[string]any{"command": "npm test"},
			rules: []AskRule{{
				Name: "bash-only", Regex: nodeRe, Action: GuardActionDeny,
				Reason: "bash blocked", ExecOnly: true, Tools: []string{"Bash"},
			}},
			wantAction: GuardActionAllow,
		},
		{
			name: "tools filter matches listed tool",
			tool: "Bash",
			args: map[string]any{"command": "npm test"},
			rules: []AskRule{{
				Name: "bash-only", Regex: nodeRe, Action: GuardActionDeny,
				Reason: "bash blocked", ExecOnly: true, Tools: []string{"Bash"},
			}},
			wantAction:     GuardActionDeny,
			wantReasonPart: "bash blocked",
		},
		{
			name: "empty action defaults to ask",
			tool: "run_command",
			args: map[string]any{"CommandLine": "npm ci"},
			rules: []AskRule{{
				Name: "default-ask", Regex: nodeRe, Reason: "confirm ci", ExecOnly: true,
			}},
			wantAction:     GuardActionAsk,
			wantReasonPart: "confirm ci",
		},
		{
			name: "invalid allow or rewrite action in AskRule is ignored",
			tool: "run_command",
			args: map[string]any{"CommandLine": "npm ci"},
			rules: []AskRule{
				{Name: "bad-allow", Regex: nodeRe, Action: GuardActionAllow, Reason: "bad"},
				{Name: "bad-rw", Regex: nodeRe, Action: GuardActionRewrite, Reason: "bad"},
			},
			wantAction: GuardActionAllow,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec := EvaluatePreTool(tc.tool, tc.args, baseCtx, PreToolOptions{
				AskRules:      tc.rules,
				EnforceLayerB: &noLayerB,
			})
			if dec.Action != tc.wantAction {
				t.Fatalf("EvaluatePreTool(%q) = %#v, want action %q", tc.tool, dec, tc.wantAction)
			}
			if tc.wantReasonPart != "" && !strings.Contains(dec.Reason, tc.wantReasonPart) {
				t.Fatalf("reason = %q, want substring %q", dec.Reason, tc.wantReasonPart)
			}
		})
	}
}

func TestEvaluatePreToolDeliveryGateCLIGlobalFlags(t *testing.T) {
	noLayerB := false
	ctx := GuardContext{
		SessionID: "sess-1",
		ExecTools: []string{"run_command"},
	}
	cases := []struct {
		cmd        string
		wantAction GuardAction
		wantReason string
	}{
		{"delivery-gate app install no-host-node -g", GuardActionAsk, "app install"},
		{"delivery-gate app install -g no-host-node", GuardActionAsk, "app install"},
		{"delivery-gate app install --global no-host-node", GuardActionAsk, "app install"},
		{"delivery-gate -g app install no-host-node", GuardActionAsk, "app install"},
		{"delivery-gate config set -g --stdin-json", GuardActionAsk, "config set"},
		{"delivery-gate config set --global --stdin-json", GuardActionAsk, "config set"},
		{"delivery-gate preset remove official/host-safety", GuardActionAsk, "preset remove"},
		{"delivery-gate config get -g --json", GuardActionAllow, ""},
		{"delivery-gate rules sync -g --json", GuardActionAllow, ""},
	}
	for _, tc := range cases {
		t.Run(tc.cmd, func(t *testing.T) {
			dec := EvaluatePreTool("run_command", map[string]any{"CommandLine": tc.cmd}, ctx, PreToolOptions{
				EnforceLayerB: &noLayerB,
			})
			if dec.Action != tc.wantAction {
				t.Fatalf("cmd %q = %#v, want action %q", tc.cmd, dec, tc.wantAction)
			}
			if tc.wantReason != "" && !strings.Contains(dec.Reason, tc.wantReason) {
				t.Fatalf("cmd %q reason = %q, want substring %q", tc.cmd, dec.Reason, tc.wantReason)
			}
		})
	}
}
