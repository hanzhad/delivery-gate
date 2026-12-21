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
				Barriers:      GuardBarriers{EnginePerimeter: true},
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

func TestEvaluatePreToolAskRulesTargetAndRedirsMatrix(t *testing.T) {
	dotenvRe := regexp.MustCompile(`(?i)(?:^|[\s'"(=/:\\])\.env(?:\.[A-Za-z0-9._-]+)?(?:[\s'",;)]|$)`)
	keyRe := regexp.MustCompile(`(?i)(?:^|[\s'"(=/:\\])(?:[^\s'"(=/:\\[\]{}|$]*[A-Za-z0-9_-])[.](?:pem|key)(?:[\s'",;)]|$)`)
	noLayerB := false

	baseCtx := GuardContext{
		SessionID:     "sess-1",
		ExecTools:     []string{"run_command", "Bash", "Shell"},
		MutatingTools: []string{"write_file", "edit_file"},
		ReadOnlyTools: []string{"read_file"},
	}

	secretsRules := []AskRule{
		{
			Name:   "deny-dotenv",
			Regex:  dotenvRe,
			Action: GuardActionDeny,
			Reason: "dotenv access blocked",
			Target: AskRuleTargetPathsAndExec,
		},
		{
			Name:   "deny-key-pem",
			Regex:  keyRe,
			Action: GuardActionDeny,
			Reason: "key or pem access blocked",
			Target: AskRuleTargetPathsAndExec,
		},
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
			name: "paths_and_exec allows prose mention in write_file Content",
			tool: "write_file",
			args: map[string]any{
				"Path":    "docs/guide.md",
				"Content": "Do not commit .env or server.key files to git.",
			},
			rules:      secretsRules,
			wantAction: GuardActionAllow,
		},
		{
			name: "paths_and_exec allows prose mention in edit_file Target and Replacement",
			tool: "edit_file",
			args: map[string]any{
				"Path":        "README.md",
				"Target":      "Configure .env.prod and tls.pem before deploy.",
				"Replacement": "Use vault instead of .env.prod and tls.pem.",
			},
			rules:      secretsRules,
			wantAction: GuardActionAllow,
		},
		{
			name: "paths_and_exec allows prose mention in Summary",
			tool: "write_file",
			args: map[string]any{
				"Path":    "docs/notes.md",
				"Summary": "Explain .env and client.pem rotation",
				"Content": "Rotate secrets regularly.",
			},
			rules:      secretsRules,
			wantAction: GuardActionAllow,
		},
		{
			name: "paths_and_exec allows jq selector with .key",
			tool: "run_command",
			args: map[string]any{"CommandLine": `jq -r '.items[].key' config.json`},
			rules:      secretsRules,
			wantAction: GuardActionAllow,
		},
		{
			name: "paths_and_exec allows jq top-level .key selector",
			tool: "run_command",
			args: map[string]any{"CommandLine": `jq '.key' data.json`},
			rules:      secretsRules,
			wantAction: GuardActionAllow,
		},
		{
			name:           "paths_and_exec denies direct dotenv path on read_file",
			tool:           "read_file",
			args:           map[string]any{"Path": ".env"},
			rules:          secretsRules,
			wantAction:     GuardActionDeny,
			wantReasonPart: "dotenv access blocked",
		},
		{
			name:           "paths_and_exec denies direct dotenv path on write_file",
			tool:           "write_file",
			args:           map[string]any{"Path": "config/.env.local", "Content": "FOO=bar"},
			rules:          secretsRules,
			wantAction:     GuardActionDeny,
			wantReasonPart: "dotenv access blocked",
		},
		{
			name:           "paths_and_exec denies direct pem path on read_file",
			tool:           "read_file",
			args:           map[string]any{"Path": "certs/server.pem"},
			rules:          secretsRules,
			wantAction:     GuardActionDeny,
			wantReasonPart: "key or pem access blocked",
		},
		{
			name:           "paths_and_exec denies direct key path on edit_file",
			tool:           "edit_file",
			args:           map[string]any{"Path": "tls/private.key", "Target": "a", "Replacement": "b"},
			rules:          secretsRules,
			wantAction:     GuardActionDeny,
			wantReasonPart: "key or pem access blocked",
		},
		{
			name:           "paths_and_exec denies shell read of dotenv",
			tool:           "run_command",
			args:           map[string]any{"CommandLine": "cat .env"},
			rules:          secretsRules,
			wantAction:     GuardActionDeny,
			wantReasonPart: "dotenv access blocked",
		},
		{
			name:           "paths_and_exec denies shell read of pem",
			tool:           "Bash",
			args:           map[string]any{"command": "head -n 5 certs/tls.pem"},
			rules:          secretsRules,
			wantAction:     GuardActionDeny,
			wantReasonPart: "key or pem access blocked",
		},
		{
			name:           "paths_and_exec denies shell redirection to dotenv",
			tool:           "run_command",
			args:           map[string]any{"CommandLine": "echo x > .env"},
			rules:          secretsRules,
			wantAction:     GuardActionDeny,
			wantReasonPart: "dotenv access blocked",
		},
		{
			name:           "paths_and_exec denies shell append redirection to key file",
			tool:           "Bash",
			args:           map[string]any{"command": "echo secret >> certs/server.key"},
			rules:          secretsRules,
			wantAction:     GuardActionDeny,
			wantReasonPart: "key or pem access blocked",
		},
		{
			name: "target exec denies shell redirection to secret",
			tool: "run_command",
			args: map[string]any{"CommandLine": "echo x > .env"},
			rules: []AskRule{{
				Name:   "exec-dotenv",
				Regex:  dotenvRe,
				Action: GuardActionDeny,
				Reason: "exec dotenv blocked",
				Target: AskRuleTargetExec,
			}},
			wantAction:     GuardActionDeny,
			wantReasonPart: "exec dotenv blocked",
		},
		{
			name: "target exec ignores non-exec file path",
			tool: "read_file",
			args: map[string]any{"Path": ".env"},
			rules: []AskRule{{
				Name:   "exec-dotenv",
				Regex:  dotenvRe,
				Action: GuardActionDeny,
				Reason: "exec dotenv blocked",
				Target: AskRuleTargetExec,
			}},
			wantAction: GuardActionAllow,
		},
		{
			name: "target all_args matches write_file Content",
			tool: "write_file",
			args: map[string]any{"Path": "docs/guide.md", "Content": "edit .env"},
			rules: []AskRule{{
				Name:   "all-dotenv",
				Regex:  dotenvRe,
				Action: GuardActionDeny,
				Reason: "all_args dotenv blocked",
				Target: AskRuleTargetAllArgs,
			}},
			wantAction:     GuardActionDeny,
			wantReasonPart: "all_args dotenv blocked",
		},
		{
			name: "target all_args denies shell redirection",
			tool: "run_command",
			args: map[string]any{"CommandLine": "echo x > .env"},
			rules: []AskRule{{
				Name:   "all-dotenv",
				Regex:  dotenvRe,
				Action: GuardActionDeny,
				Reason: "all_args redir blocked",
				Target: AskRuleTargetAllArgs,
			}},
			wantAction:     GuardActionDeny,
			wantReasonPart: "all_args redir blocked",
		},
		{
			name: "legacy empty target with ExecOnly false matches write_file Content",
			tool: "write_file",
			args: map[string]any{"Path": "docs/guide.md", "Content": "edit .env"},
			rules: []AskRule{{
				Name:     "legacy-all",
				Regex:    dotenvRe,
				Action:   GuardActionDeny,
				Reason:   "legacy all blocked",
				ExecOnly: false,
			}},
			wantAction:     GuardActionDeny,
			wantReasonPart: "legacy all blocked",
		},
		{
			name: "legacy empty target with ExecOnly true denies shell redirection",
			tool: "run_command",
			args: map[string]any{"CommandLine": "echo x > .env"},
			rules: []AskRule{{
				Name:     "legacy-exec",
				Regex:    dotenvRe,
				Action:   GuardActionDeny,
				Reason:   "legacy exec redir blocked",
				ExecOnly: true,
			}},
			wantAction:     GuardActionDeny,
			wantReasonPart: "legacy exec redir blocked",
		},
		{
			name: "explicit target overrides ExecOnly true on file path",
			tool: "read_file",
			args: map[string]any{"Path": ".env"},
			rules: []AskRule{{
				Name:     "explicit-target-wins",
				Regex:    dotenvRe,
				Action:   GuardActionDeny,
				Reason:   "explicit target wins",
				ExecOnly: true,
				Target:   AskRuleTargetPathsAndExec,
			}},
			wantAction:     GuardActionDeny,
			wantReasonPart: "explicit target wins",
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
