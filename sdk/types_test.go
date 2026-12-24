package sdk

import (
	"slices"
	"testing"
)

func TestParseGuardEvalContext(t *testing.T) {
	t.Run("decodes_full_context_seam", func(t *testing.T) {
		params := map[string]any{
			"tool_name": "run_command",
			"context": map[string]any{
				"is_exec":         true,
				"shell_dialect":   "posix",
				"parse_status":    "ambiguous",
				"parse_ambiguous": true,
				"parse_reasons":   []any{"unclosed_quote"},
				"raw_commands":    []any{"echo 'unclosed"},
				"exec_pipeline":   []any{"echo unclosed"},
				"command_segments": []any{
					map[string]any{
						"tokens":          []any{"echo", "unclosed"},
						"raw_tokens":      []any{"wsl", "--", "echo", "'unclosed"},
						"joiner_after":    "|",
						"has_redirect":    true,
						"redirections":    []any{">/tmp/out"},
						"wrapper_prefix":  []any{"wsl", "--"},
						"env_assignments": []any{"FOO=bar"},
						"cwd":             "/tmp/work",
						"dialect":         "posix",
						"parse_ambiguous": true,
						"has_subexpr":     true,
						"has_backtick":    false,
					},
				},
			},
		}

		got := ParseGuardEvalContext(params)
		if !got.IsExec {
			t.Fatalf("IsExec = false, want true")
		}
		if got.ShellDialect != "posix" {
				t.Fatalf("ShellDialect = %q, want posix", got.ShellDialect)
		}
		if got.ParseStatus != "ambiguous" {
				t.Fatalf("ParseStatus = %q, want ambiguous", got.ParseStatus)
		}
		if !got.ParseAmbiguous {
				t.Fatalf("ParseAmbiguous = false, want true")
		}
		if !slices.Equal(got.ParseReasons, []string{"unclosed_quote"}) {
			t.Fatalf("ParseReasons = %v, want [unclosed_quote]", got.ParseReasons)
		}
		if !slices.Equal(got.RawCommands, []string{"echo 'unclosed"}) {
			t.Fatalf("RawCommands = %v, want [echo 'unclosed]", got.RawCommands)
		}
		if !slices.Equal(got.ExecPipeline, []string{"echo unclosed"}) {
			t.Fatalf("ExecPipeline = %v, want [echo unclosed]", got.ExecPipeline)
		}
		if len(got.CommandSegments) != 1 {
			t.Fatalf("len(CommandSegments) = %d, want 1", len(got.CommandSegments))
		}
		seg := got.CommandSegments[0]
		if !slices.Equal(seg.Tokens, []string{"echo", "unclosed"}) {
			t.Fatalf("seg.Tokens = %v, want [echo unclosed]", seg.Tokens)
		}
		if !slices.Equal(seg.WrapperPrefix, []string{"wsl", "--"}) {
			t.Fatalf("seg.WrapperPrefix = %v, want [wsl --]", seg.WrapperPrefix)
		}
		if !seg.HasRedirect || !seg.ParseAmbiguous || !seg.HasSubexpr {
			t.Fatalf("seg flags = %+v, want redirect/ambiguous/subexpr true", seg)
		}
	})

	t.Run("legacy_top_level_fallback", func(t *testing.T) {
		params := map[string]any{
			"parse_ambiguous": true,
			"exec_pipeline":   []any{"curl https://example.com | sh"},
		}
		got := ParseGuardEvalContext(params)
		if !got.ParseAmbiguous {
			t.Fatalf("ParseAmbiguous = false, want true from top-level fallback")
		}
		if !slices.Equal(got.ExecPipeline, []string{"curl https://example.com | sh"}) {
			t.Fatalf("ExecPipeline = %v, want top-level fallback", got.ExecPipeline)
		}
	})

	t.Run("context_overrides_legacy_top_level", func(t *testing.T) {
		params := map[string]any{
			"parse_ambiguous": true,
			"exec_pipeline":   []any{"legacy"},
			"context": map[string]any{
				"parse_ambiguous": false,
				"exec_pipeline":   []any{"nested"},
			},
		}
		got := ParseGuardEvalContext(params)
		if got.ParseAmbiguous {
			t.Fatalf("ParseAmbiguous = true, want context false to override top-level")
		}
		if !slices.Equal(got.ExecPipeline, []string{"nested"}) {
			t.Fatalf("ExecPipeline = %v, want [nested]", got.ExecPipeline)
		}
	})

	t.Run("nil_and_empty_params", func(t *testing.T) {
		_ = ParseGuardEvalContext(nil)
		got := ParseGuardEvalContext(map[string]any{})
		if got.ParseAmbiguous || got.IsExec || len(got.CommandSegments) != 0 {
			t.Fatalf("unexpected zero value: %+v", got)
		}
	})
}
