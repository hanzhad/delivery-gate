package core

import (
	"regexp"
	"testing"
)

func TestEvaluatePreToolAmbiguousExecFailsClosed(t *testing.T) {
	baseCtx := GuardContext{
		Cwd:       "/tmp/work",
		ExecTools: []string{"run_command"},
	}
	cases := []struct {
		name      string
		tool      string
		args      map[string]any
		isWindows bool
		want      GuardAction
	}{
		{
			name: "command_line_unclosed_single_quote_unscoped_allows",
			tool: "run_command",
			args: map[string]any{"CommandLine": "echo 'unclosed"},
			want: GuardActionAllow,
		},
		{
			name: "command_unclosed_single_quote_unscoped_allows",
			tool: "run_command",
			args: map[string]any{"command": "echo 'unclosed"},
			want: GuardActionAllow,
		},
		{
			name: "cmd_unclosed_double_quote_unscoped_allows",
			tool: "run_command",
			args: map[string]any{"cmd": `echo "unclosed`},
			want: GuardActionAllow,
		},
		{
			name: "script_unclosed_single_quote_unscoped_allows",
			tool: "run_command",
			args: map[string]any{"script": "echo 'unclosed"},
			want: GuardActionAllow,
		},
		{
			name:      "posix_trailing_backslash_unscoped_allows",
			tool:      "run_command",
			args:      map[string]any{"CommandLine": `echo trailing\`},
			isWindows: false,
			want:      GuardActionAllow,
		},
		{
			name: "argv_excluded_from_parse_ambiguous",
			tool: "run_command",
			args: map[string]any{"argv": []string{"echo", "'unclosed"}},
			want: GuardActionAllow,
		},
		{
			name: "non_exec_tool_ignores_quote",
			tool: "read_file",
			args: map[string]any{"Path": "/tmp/file'quote"},
			want: GuardActionAllow,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := baseCtx
			c.IsWindows = tc.isWindows
			dec := EvaluatePreTool(tc.tool, tc.args, c, PreToolOptions{})
			if dec.Action != tc.want {
				t.Fatalf("EvaluatePreTool(%q, %v) action = %q (reason=%q), want %q", tc.tool, tc.args, dec.Action, dec.Reason, tc.want)
			}
		})
	}
}

func TestEvaluatePreToolAmbiguousScopedEnginePerimeter(t *testing.T) {
	ctx := GuardContext{
		Cwd:       "/tmp/work",
		HomeDir:   "/tmp/dg-home",
		StateDir:  "/tmp/dg-state",
		ExecTools: []string{"run_command"},
	}
	opts := PreToolOptions{
		Barriers: GuardBarriers{EnginePerimeter: true},
	}
	cases := []struct {
		name string
		cmd  string
		want GuardAction
	}{
		{name: "benign_ambiguous_allows", cmd: "echo 'unclosed", want: GuardActionAllow},
		{name: "refs_delivery_gate_cli_asks", cmd: "echo 'unclosed && delivery-gate config set", want: GuardActionAsk},
		{name: "refs_delivery_gate_env_read_asks", cmd: "echo $DELIVERY_GATE_HOME 'unclosed", want: GuardActionAsk},
		{name: "mutates_delivery_gate_env_denies", cmd: "export DELIVERY_GATE_HOME=/tmp/x 'unclosed", want: GuardActionDeny},
		{name: "refs_dot_delivery_gate_dir_asks", cmd: "cat .delivery-gate/config.json 'unclosed", want: GuardActionAsk},
		{name: "refs_dot_delivery_gate_env_secret_denies", cmd: "cat .delivery-gate/.env 'unclosed", want: GuardActionDeny},
		{name: "refs_home_dir_asks", cmd: "ls /tmp/dg-home/apps 'unclosed", want: GuardActionAsk},
		{name: "refs_state_dir_asks", cmd: "ls /tmp/dg-state/receipts 'unclosed", want: GuardActionAsk},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec := EvaluatePreTool("run_command", map[string]any{"CommandLine": tc.cmd}, ctx, opts)
			if dec.Action != tc.want {
				t.Fatalf("EvaluatePreTool(%q) action = %q (reason=%q), want %q", tc.cmd, dec.Action, dec.Reason, tc.want)
			}
		})
	}
}

func TestEvaluatePreToolAmbiguousScopedHostCheckoutWrite(t *testing.T) {
	enforceB := true
	opts := PreToolOptions{
		Barriers:      GuardBarriers{HostCheckoutWrite: true},
		EnforceLayerB: &enforceB,
	}
	cases := []struct {
		name string
		ctx  GuardContext
		cmd  string
		want GuardAction
	}{
		{
			name: "cwd_in_host_checkout_outside_writable_roots_asks",
			ctx: GuardContext{
				Cwd:           "/tmp/host-repo",
				ProjectRoot:   "/tmp/host-repo",
				WritableRoots: []string{"/tmp/slot-work"},
				ExecTools:     []string{"run_command"},
			},
			cmd:  "echo 'unclosed",
			want: GuardActionAsk,
		},
		{
			name: "cwd_in_writable_root_referencing_project_root_asks",
			ctx: GuardContext{
				Cwd:           "/tmp/slot-work",
				ProjectRoot:   "/tmp/host-repo",
				WritableRoots: []string{"/tmp/slot-work"},
				ExecTools:     []string{"run_command"},
			},
			cmd:  "cat /tmp/host-repo/README.md 'unclosed",
			want: GuardActionAsk,
		},
		{
			name: "cwd_in_writable_root_without_project_root_ref_allows",
			ctx: GuardContext{
				Cwd:           "/tmp/slot-work",
				ProjectRoot:   "/tmp/host-repo",
				WritableRoots: []string{"/tmp/slot-work"},
				ExecTools:     []string{"run_command"},
			},
			cmd:  "echo 'unclosed",
			want: GuardActionAllow,
		},
		{
			name: "cwd_outside_host_checkout_without_ref_allows",
			ctx: GuardContext{
				Cwd:           "/tmp/other",
				ProjectRoot:   "/tmp/host-repo",
				WritableRoots: []string{"/tmp/slot-work"},
				ExecTools:     []string{"run_command"},
			},
			cmd:  "echo 'unclosed",
			want: GuardActionAllow,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec := EvaluatePreTool("run_command", map[string]any{"CommandLine": tc.cmd}, tc.ctx, opts)
			if dec.Action != tc.want {
				t.Fatalf("EvaluatePreTool(%q, cwd=%q) action = %q (reason=%q), want %q", tc.cmd, tc.ctx.Cwd, dec.Action, dec.Reason, tc.want)
			}
		})
	}
}

func TestEvaluatePreToolAmbiguousAskRuleMatchesRawCommand(t *testing.T) {
	ctx := GuardContext{
		Cwd:       "/tmp/work",
		ExecTools: []string{"run_command"},
	}
	opts := PreToolOptions{
		AskRules: []AskRule{
			{Name: "deny-curl", Regex: regexp.MustCompile(`curl`), Target: AskRuleTargetExec, Action: GuardActionDeny, Reason: "blocked curl"},
			{Name: "ask-rm", Regex: regexp.MustCompile(`rm\s+-rf`), Target: AskRuleTargetExec, Action: GuardActionAsk, Reason: "confirm rm"},
		},
	}
	cases := []struct {
		name string
		cmd  string
		want GuardAction
	}{
		{name: "deny_rule_matches_raw_ambiguous", cmd: "echo 'unclosed && curl https://example.com", want: GuardActionDeny},
		{name: "ask_rule_matches_raw_ambiguous", cmd: "echo 'unclosed && rm -rf /tmp/foo", want: GuardActionAsk},
		{name: "non_matching_ambiguous_allows", cmd: "echo 'unclosed", want: GuardActionAllow},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dec := EvaluatePreTool("run_command", map[string]any{"CommandLine": tc.cmd}, ctx, opts)
			if dec.Action != tc.want {
				t.Fatalf("EvaluatePreTool(%q) action = %q (reason=%q), want %q", tc.cmd, dec.Action, dec.Reason, tc.want)
			}
		})
	}
}

func TestEvaluatePreToolEmptyExecInvokesMatcherOnce(t *testing.T) {
	ctx := GuardContext{
		Cwd:       "/tmp/work",
		ExecTools: []string{"run_command"},
	}

	t.Run("empty_exec_calls_matcher_once", func(t *testing.T) {
		calls := 0
		var gotViews []string
		opts := PreToolOptions{
			AdapterRules: []CommandGuardRule{
				{
					Name: "exec-guard",
					Matcher: func(view string, _ map[string]any) *GuardDecision {
						calls++
						gotViews = append(gotViews, view)
						return &GuardDecision{Action: GuardActionAsk, Reason: "empty exec check"}
					},
				},
			},
		}
		dec := EvaluatePreTool("run_command", map[string]any{}, ctx, opts)
		if calls != 1 {
			t.Fatalf("matcher calls = %d (views=%q), want 1", calls, gotViews)
		}
		if gotViews[0] != "" {
			t.Fatalf("matcher view = %q, want empty string", gotViews[0])
		}
		if dec.Action != GuardActionAsk {
			t.Fatalf("EvaluatePreTool action = %q (reason=%q), want %q", dec.Action, dec.Reason, GuardActionAsk)
		}
	})

	t.Run("non_exec_empty_does_not_call_matcher", func(t *testing.T) {
		calls := 0
		opts := PreToolOptions{
			AdapterRules: []CommandGuardRule{
				{
					Name: "exec-guard",
					Matcher: func(_ string, _ map[string]any) *GuardDecision {
						calls++
						return &GuardDecision{Action: GuardActionAsk, Reason: "should not run"}
					},
				},
			},
		}
		dec := EvaluatePreTool("read_file", map[string]any{}, ctx, opts)
		if calls != 0 {
			t.Fatalf("matcher calls = %d, want 0", calls)
		}
		if dec.Action != GuardActionAllow {
			t.Fatalf("EvaluatePreTool action = %q, want %q", dec.Action, GuardActionAllow)
		}
	})
}

func TestEvaluatePreToolAmbiguousArgvOnlyEscalation(t *testing.T) {
	t.Run("engine_perimeter_delivery_gate_cli_asks", func(t *testing.T) {
		ctx := GuardContext{
			Cwd:       "/tmp/work",
			HomeDir:   "/tmp/dg-home",
			StateDir:  "/tmp/dg-state",
			ExecTools: []string{"run_command"},
		}
		opts := PreToolOptions{Barriers: GuardBarriers{EnginePerimeter: true}}
		dec := EvaluatePreTool("run_command", map[string]any{
			"argv": []string{"bash", "-c", "echo 'unclosed && delivery-gate config set"},
		}, ctx, opts)
		if dec.Action != GuardActionAsk {
			t.Fatalf("action = %q (reason=%q), want %q", dec.Action, dec.Reason, GuardActionAsk)
		}
	})

	t.Run("host_checkout_write_project_root_ref_from_writable_root_asks", func(t *testing.T) {
		enforceB := true
		ctx := GuardContext{
			Cwd:           "/tmp/slot-work",
			ProjectRoot:   "/tmp/host-repo",
			WritableRoots: []string{"/tmp/slot-work"},
			ExecTools:     []string{"run_command"},
		}
		opts := PreToolOptions{
			Barriers:      GuardBarriers{HostCheckoutWrite: true},
			EnforceLayerB: &enforceB,
		}
		dec := EvaluatePreTool("run_command", map[string]any{
			"argv": []string{"bash", "-c", "cat /tmp/host-repo/README.md 'unclosed"},
		}, ctx, opts)
		if dec.Action != GuardActionAsk {
			t.Fatalf("action = %q (reason=%q), want %q", dec.Action, dec.Reason, GuardActionAsk)
		}
	})

	t.Run("ask_rule_matches_curl_in_argv_only_ambiguous", func(t *testing.T) {
		ctx := GuardContext{
			Cwd:       "/tmp/work",
			ExecTools: []string{"run_command"},
		}
		opts := PreToolOptions{
			AskRules: []AskRule{
				{Name: "deny-curl", Regex: regexp.MustCompile(`curl`), Target: AskRuleTargetExec, Action: GuardActionDeny, Reason: "blocked curl"},
			},
		}
		dec := EvaluatePreTool("run_command", map[string]any{
			"argv": []string{"bash", "-c", "echo 'unclosed && curl https://example.com"},
		}, ctx, opts)
		if dec.Action != GuardActionDeny {
			t.Fatalf("action = %q (reason=%q), want %q", dec.Action, dec.Reason, GuardActionDeny)
		}
	})
}
