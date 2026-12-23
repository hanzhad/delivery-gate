package core

import (
	"regexp"
	"slices"
	"testing"
)

func TestIsShellParseAmbiguous(t *testing.T) {
	cases := []struct {
		name  string
		text  string
		posix bool
		want  bool
	}{
		{"empty", "", true, false},
		{"plain", "tool_a arg1 arg2", true, false},
		{"balanced_double", `tool_a "hello world"`, true, false},
		{"balanced_single", `tool_a 'hello world'`, true, false},
		{"escaped_quote_in_double", `tool_a "a\"b"`, true, false},
		{"escaped_backslash_end", `tool_a foo\\`, true, false},
		{"unclosed_double", `tool_a "hello`, true, true},
		{"unclosed_single", `tool_a 'hello`, true, true},
		{"trailing_backslash_posix", `tool_a foo\`, true, true},
		{"trailing_backslash_non_posix", `tool_a foo\`, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := IsShellParseAmbiguous(tc.text, tc.posix)
			if got != tc.want {
				t.Fatalf("IsShellParseAmbiguous(%q, %v) = %v, want %v", tc.text, tc.posix, got, tc.want)
			}
		})
	}
}

func TestExtractExecPipeline(t *testing.T) {
	ctx := GuardContext{Cwd: "/tmp", ExecTools: []string{"run_command"}}

	cases := []struct {
		name          string
		args          map[string]any
		wantPipelines []string
		wantAmbig     bool
	}{
		{
			name:          "single_pipe",
			args:          map[string]any{"command": "tool_a arg1 | tool_b arg2"},
			wantPipelines: []string{"tool_a arg1 | tool_b arg2"},
			wantAmbig:     false,
		},
		{
			name:          "multi_stage_pipe",
			args:          map[string]any{"command": "tool_a | tool_b | tool_c"},
			wantPipelines: []string{"tool_a | tool_b", "tool_b | tool_c"},
			wantAmbig:     false,
		},
		{
			name:          "non_pipe_joiners",
			args:          map[string]any{"command": "tool_a && tool_b; tool_c || tool_d"},
			wantPipelines: nil,
			wantAmbig:     false,
		},
		{
			name:          "nested_shell_wrapper",
			args:          map[string]any{"command": `sh -c "tool_a x | tool_b y"`},
			wantPipelines: []string{"tool_a x | tool_b y"},
			wantAmbig:     false,
		},
		{
			name:          "unclosed_quote_ambiguous",
			args:          map[string]any{"command": `tool_a "unclosed | tool_b`},
			wantPipelines: nil,
			wantAmbig:     true,
		},
		{
			name:          "non_command_map",
			args:          map[string]any{"path": "tool_a | tool_b"},
			wantPipelines: nil,
			wantAmbig:     false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotPipes, gotAmbig := ExtractExecPipeline(tc.args, ctx)
			if !slices.Equal(gotPipes, tc.wantPipelines) {
				t.Fatalf("pipelines = %v, want %v", gotPipes, tc.wantPipelines)
			}
			if gotAmbig != tc.wantAmbig {
				t.Fatalf("ambiguous = %v, want %v", gotAmbig, tc.wantAmbig)
			}
		})
	}
}

func TestEvaluatePreToolExecPipelineAskRules(t *testing.T) {
	ctx := GuardContext{
		Cwd:       "/tmp",
		ExecTools: []string{"run_command"},
	}
	pipeRe := regexp.MustCompile(`tool_a\b.*\|\s*tool_b\b`)
	rules := []AskRule{
		{
			Name:     "pipe-pair-rule",
			Regex:    pipeRe,
			Action:   GuardActionAsk,
			Reason:   "pipe pair detected",
			ExecOnly: true,
		},
	}
	opts := PreToolOptions{AskRules: rules}

	cases := []struct {
		name       string
		tool       string
		args       map[string]any
		wantAction GuardAction
	}{
		{
			name:       "matches_direct_pipe",
			tool:       "run_command",
			args:       map[string]any{"command": "tool_a arg1 | tool_b arg2"},
			wantAction: GuardActionAsk,
		},
		{
			name:       "matches_wrapped_pipe",
			tool:       "run_command",
			args:       map[string]any{"command": `sh -c "tool_a x | tool_b y"`},
			wantAction: GuardActionAsk,
		},
		{
			name:       "skips_non_exec_tool",
			tool:       "write_file",
			args:       map[string]any{"path": "notes.md", "content": "tool_a | tool_b"},
			wantAction: GuardActionAllow,
		},
		{
			name:       "skips_non_pipe_joiner",
			tool:       "run_command",
			args:       map[string]any{"command": "tool_a && tool_b"},
			wantAction: GuardActionAllow,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := EvaluatePreTool(tc.tool, tc.args, ctx, opts)
			if got.Action != tc.wantAction {
				t.Fatalf("Action = %q (reason %q), want %q", got.Action, got.Reason, tc.wantAction)
			}
		})
	}
}