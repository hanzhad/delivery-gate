package core

import "testing"

func TestEvaluatePreToolAmbiguousExecFailsClosed(t *testing.T) {
	ctx := GuardContext{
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
			name: "command_line_unclosed_single_quote",
			tool: "run_command",
			args: map[string]any{"CommandLine": "echo 'unclosed"},
			want: GuardActionAsk,
		},
		{
			name: "command_unclosed_single_quote",
			tool: "run_command",
			args: map[string]any{"command": "echo 'unclosed"},
			want: GuardActionAsk,
		},
		{
			name: "cmd_unclosed_double_quote",
			tool: "run_command",
			args: map[string]any{"cmd": `echo "unclosed`},
			want: GuardActionAsk,
		},
		{
			name: "script_unclosed_single_quote",
			tool: "run_command",
			args: map[string]any{"script": "echo 'unclosed"},
			want: GuardActionAsk,
		},
		{
			name:      "posix_trailing_backslash",
			tool:      "run_command",
			args:      map[string]any{"CommandLine": `echo trailing\`},
			isWindows: false,
			want:      GuardActionAsk,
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
			c := ctx
			c.IsWindows = tc.isWindows
			dec := EvaluatePreTool(tc.tool, tc.args, c, PreToolOptions{})
			if dec.Action != tc.want {
				t.Fatalf("EvaluatePreTool(%q, %v) action = %q (reason=%q), want %q", tc.tool, tc.args, dec.Action, dec.Reason, tc.want)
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