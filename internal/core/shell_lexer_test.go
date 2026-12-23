package core

import (
	"slices"
	"strings"
	"testing"
)

func hasDiagnostic(diags []ShellParseDiagnostic, kind ShellAmbiguityKind, sev ShellAmbiguitySeverity) bool {
	for _, d := range diags {
		if d.Kind == kind && (sev == "" || d.Severity == sev) {
			return true
		}
	}
	return false
}

func TestParseShellPowerShellConstructs(t *testing.T) {
	t.Run("single_quoted_here_string", func(t *testing.T) {
		src := "tool_a -m @'\ndon't close \"here\" `tick` | tool_b\n'@"
		res := ParseShell(src, ShellDialectPowerShell)
		if res.Dialect != ShellDialectPowerShell {
			t.Fatalf("Dialect = %q, want %q", res.Dialect, ShellDialectPowerShell)
		}
		if res.HasLexError() {
			t.Fatalf("unexpected lex error: %+v", res.Diagnostics)
		}
		if res.HasOpaqueConstruct() {
			t.Fatalf("unexpected opaque diagnostic: %+v", res.Diagnostics)
		}
		if res.HasSubexpr {
			t.Fatalf("single-quoted here-string must not set HasSubexpr")
		}
		if len(res.Segments) != 1 {
			t.Fatalf("len(Segments) = %d, want 1 (%+v)", len(res.Segments), res.Segments)
		}
	})

	t.Run("double_quoted_here_string_tracks_subexpr_and_backtick", func(t *testing.T) {
		src := "tool_a -m @\"\nline `" + `"` + " $(tool_b)\n\"@"
		res := ParseShell(src, ShellDialectPowerShell)
		if res.HasLexError() {
			t.Fatalf("unexpected lex error: %+v", res.Diagnostics)
		}
		if !res.HasSubexpr {
			t.Fatalf("double-quoted here-string with $(...) must set HasSubexpr")
		}
		if len(res.Segments) != 1 {
			t.Fatalf("len(Segments) = %d, want 1", len(res.Segments))
		}
	})

	t.Run("unterminated_here_string", func(t *testing.T) {
		res := ParseShell("tool_a @'\nnever closed", ShellDialectPowerShell)
		if !res.HasLexError() || !hasDiagnostic(res.Diagnostics, AmbiguityUnclosedHereString, AmbiguitySeverityError) {
			t.Fatalf("expected unclosed_here_string error, got %+v", res.Diagnostics)
		}
	})

	t.Run("doubled_quotes_and_backtick_escapes", func(t *testing.T) {
		src := "tool_a 'it''s' \"say \"\"hi\"\" `\"ok`\"\" C:\\dir\\file.txt"
		res := ParseShell(src, ShellDialectPowerShell)
		if res.HasLexError() || res.HasOpaqueConstruct() {
			t.Fatalf("unexpected diagnostics: %+v", res.Diagnostics)
		}
		var vals []string
		for _, tok := range res.Tokens {
			vals = append(vals, tok.Value)
		}
		want := []string{"tool_a", "it's", `say "hi" "ok"`, `C:\dir\file.txt`}
		if !slices.Equal(vals, want) {
			t.Fatalf("tokens = %q, want %q", vals, want)
		}
	})

	t.Run("trailing_backtick_escape_error", func(t *testing.T) {
		res := ParseShell("tool_a arg`", ShellDialectPowerShell)
		if !res.HasLexError() || !hasDiagnostic(res.Diagnostics, AmbiguityTrailingEscape, AmbiguitySeverityError) {
			t.Fatalf("expected trailing_escape error, got %+v", res.Diagnostics)
		}
	})

	t.Run("block_and_line_comments_ignored", func(t *testing.T) {
		src := "tool_a <# don't \"break\" #> arg1 # it's a comment\n"
		res := ParseShell(src, ShellDialectPowerShell)
		if res.HasLexError() || res.HasOpaqueConstruct() {
			t.Fatalf("unexpected diagnostics: %+v", res.Diagnostics)
		}
		if len(res.Segments) == 0 || len(res.Segments[0].Tokens) < 2 {
			t.Fatalf("expected tool_a and arg1 tokens, got %+v", res.Segments)
		}
	})

	t.Run("unclosed_block_comment", func(t *testing.T) {
		res := ParseShell("tool_a <# unclosed comment", ShellDialectPowerShell)
		if !res.HasLexError() || !hasDiagnostic(res.Diagnostics, AmbiguityUnclosedBlockComment, AmbiguitySeverityError) {
			t.Fatalf("expected unclosed_block_comment error, got %+v", res.Diagnostics)
		}
	})

	t.Run("stop_parsing_token", func(t *testing.T) {
		src := "tool_a --% \"unclosed | still tail"
		res := ParseShell(src, ShellDialectPowerShell)
		if res.HasLexError() {
			t.Fatalf("stop-parsing tail must not cause lex error: %+v", res.Diagnostics)
		}
		if !res.HasOpaqueConstruct() || !hasDiagnostic(res.Diagnostics, AmbiguityStopParsing, AmbiguitySeverityOpaque) {
			t.Fatalf("expected stop_parsing opaque diagnostic, got %+v", res.Diagnostics)
		}
		foundTail := false
		for _, tok := range res.Tokens {
			if tok.Kind == TokenStopParsingTail {
				foundTail = true
				break
			}
		}
		if !foundTail {
			t.Fatalf("expected TokenStopParsingTail token, got %+v", res.Tokens)
		}
		if len(res.Segments) != 1 {
			t.Fatalf("stop-parsing must keep one segment, got %d", len(res.Segments))
		}
	})
}

func TestParseShellPowerShellUnicodeQuoteOrDashScope(t *testing.T) {
	unquoted := []struct {
		name string
		src  string
	}{
		{"em_dash_unquoted", "tool_a \u2014flag"},
		{"curly_double_unquoted", "tool_a \u201cvalue\u201d"},
		{"curly_single_unquoted", "tool_a \u2018value\u2019"},
	}
	for _, tc := range unquoted {
		t.Run(tc.name, func(t *testing.T) {
			res := ParseShell(tc.src, ShellDialectPowerShell)
			if !hasDiagnostic(res.Diagnostics, AmbiguityUnicodeQuoteOrDash, AmbiguitySeverityOpaque) {
				t.Fatalf("expected unicode_quote_or_dash opaque diagnostic for %q, got %+v", tc.src, res.Diagnostics)
			}
		})
	}

	quotedOrComment := []struct {
		name string
		src  string
	}{
		{"double_quoted_em_dash_and_apostrophe", "tool_a -m \"fix \u2014 don\u2019t break\""},
		{"single_quoted_curly_quotes", "tool_a -m '\u201chello\u201d \u2013 world'"},
		{"single_here_string", "tool_a -m @'\nfix \u2014 it\u2019s fine\n'@"},
		{"double_here_string", "tool_a -m @\"\nfix \u2014 it\u2019s fine\n\"@"},
		{"line_comment", "tool_a arg # note \u2014 don\u2019t fail"},
		{"block_comment", "tool_a <# note \u2014 don\u2019t fail #> arg"},
	}
	for _, tc := range quotedOrComment {
		t.Run(tc.name, func(t *testing.T) {
			res := ParseShell(tc.src, ShellDialectPowerShell)
			if res.HasLexError() {
				t.Fatalf("unexpected lex error for %q: %+v", tc.src, res.Diagnostics)
			}
			if hasDiagnostic(res.Diagnostics, AmbiguityUnicodeQuoteOrDash, "") {
				t.Fatalf("unicode_quote_or_dash must not fire inside quotes or comments for %q, got %+v", tc.src, res.Diagnostics)
			}
		})
	}
}

func TestParseShellCmdFDDuplication(t *testing.T) {
	res := ParseShell("dir 2>&1", ShellDialectCmd)
	if res.HasLexError() {
		t.Fatalf("unexpected lex error: %+v", res.Diagnostics)
	}
	if len(res.Segments) != 1 {
		t.Fatalf("len(Segments) = %d, want 1 (%+v)", len(res.Segments), res.Segments)
	}
	found := false
	for _, tok := range res.Tokens {
		if tok.Kind == TokenOperator && tok.Value == "&" {
			t.Fatalf("unexpected TokenOperator(&) in %+v", res.Tokens)
		}
		if tok.Kind == TokenRedir && tok.Value == "2>&1" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected TokenRedir(2>&1), got %+v", res.Tokens)
	}
}

func TestParseShellPOSIXConstructs(t *testing.T) {
	t.Run("heredoc_plain", func(t *testing.T) {
		src := "cat <<EOF\nhello world\nEOF"
		res := ParseShell(src, ShellDialectPOSIX)
		if res.HasLexError() {
			t.Fatalf("unexpected lex error: %+v", res.Diagnostics)
		}
		foundBody := false
		for _, tok := range res.Tokens {
			if tok.Kind == TokenHereDocBody && strings.Contains(tok.Value, "hello world") {
				foundBody = true
			}
		}
		if !foundBody {
			t.Fatalf("expected TokenHereDocBody containing body, got %+v", res.Tokens)
		}
	})

	t.Run("heredoc_strip_tabs", func(t *testing.T) {
		src := "cat <<-EOF\n\tindented line\n\tEOF"
		res := ParseShell(src, ShellDialectPOSIX)
		if res.HasLexError() {
			t.Fatalf("unexpected lex error for <<-EOF: %+v", res.Diagnostics)
		}
	})

	t.Run("heredoc_single_quoted_with_pipe", func(t *testing.T) {
		src := "cat <<'EOF' | grep x\nliteral | not a pipe\nEOF"
		res := ParseShell(src, ShellDialectPOSIX)
		if res.HasLexError() {
			t.Fatalf("unexpected lex error: %+v", res.Diagnostics)
		}
		if len(res.Segments) != 2 {
			t.Fatalf("len(Segments) = %d, want 2 (cat | grep x), got %+v", len(res.Segments), res.Segments)
		}
	})

	t.Run("heredoc_double_quoted", func(t *testing.T) {
		src := "cat <<\"EOF\"\nbody text\nEOF"
		res := ParseShell(src, ShellDialectPOSIX)
		if res.HasLexError() {
			t.Fatalf("unexpected lex error for <<\"EOF\": %+v", res.Diagnostics)
		}
	})

	t.Run("heredoc_unclosed", func(t *testing.T) {
		res := ParseShell("cat <<EOF\nnever terminated", ShellDialectPOSIX)
		if !res.HasLexError() || !hasDiagnostic(res.Diagnostics, AmbiguityUnclosedHeredoc, AmbiguitySeverityError) {
			t.Fatalf("expected unclosed_heredoc error, got %+v", res.Diagnostics)
		}
	})

	t.Run("ansi_c_quoting", func(t *testing.T) {
		res := ParseShell(`echo $'it\'s\\ok'`, ShellDialectPOSIX)
		if res.HasLexError() || res.HasOpaqueConstruct() {
			t.Fatalf("unexpected diagnostics: %+v", res.Diagnostics)
		}
		if len(res.Tokens) < 2 || res.Tokens[1].Value != `it's\ok` {
			t.Fatalf("tokens = %+v, want second token `it's\\ok`", res.Tokens)
		}
	})

	t.Run("hash_comment_skipped", func(t *testing.T) {
		res := ParseShell("echo ok # it's a \"comment\"\n", ShellDialectPOSIX)
		if res.HasLexError() {
			t.Fatalf("unexpected lex error: %+v", res.Diagnostics)
		}
		if len(res.Segments) == 0 || len(res.Segments[0].Tokens) != 2 {
			t.Fatalf("expected 2 tokens before comment, got %+v", res.Segments)
		}
	})

	t.Run("subexpr_nesting_within_limit", func(t *testing.T) {
		src := "echo " + strings.Repeat("$(", 16) + "ok" + strings.Repeat(")", 16)
		res := ParseShell(src, ShellDialectPOSIX)
		if res.HasLexError() {
			t.Fatalf("depth 16 must not error: %+v", res.Diagnostics)
		}
		if !res.HasSubexpr {
			t.Fatalf("expected HasSubexpr=true for $(...)")
		}
		if hasDiagnostic(res.Diagnostics, AmbiguityMaxDepthExceeded, "") {
			t.Fatalf("depth 16 must not exceed max depth: %+v", res.Diagnostics)
		}
	})

	t.Run("subexpr_nesting_exceeds_limit", func(t *testing.T) {
		src := "echo " + strings.Repeat("$(", 17) + "ok" + strings.Repeat(")", 17)
		res := ParseShell(src, ShellDialectPOSIX)
		if !hasDiagnostic(res.Diagnostics, AmbiguityMaxDepthExceeded, AmbiguitySeverityOpaque) {
			t.Fatalf("depth 17 must emit max_depth_exceeded opaque, got %+v", res.Diagnostics)
		}
	})

	t.Run("subexpr_unclosed", func(t *testing.T) {
		res := ParseShell("echo $(tool_a", ShellDialectPOSIX)
		if !res.HasLexError() || !hasDiagnostic(res.Diagnostics, AmbiguityUnclosedSubexpr, AmbiguitySeverityError) {
			t.Fatalf("expected unclosed_subexpr error, got %+v", res.Diagnostics)
		}
	})

	t.Run("nested_backticks_opaque", func(t *testing.T) {
		src := "echo `echo \\`date\\``"
		res := ParseShell(src, ShellDialectPOSIX)
		if !res.HasOpaqueConstruct() || !hasDiagnostic(res.Diagnostics, AmbiguityNestedBacktick, AmbiguitySeverityOpaque) {
			t.Fatalf("expected nested_backtick opaque diagnostic, got %+v", res.Diagnostics)
		}
	})
}

func TestUnwrapCommandCrossDialect(t *testing.T) {
	t.Run("wsl_switches_to_posix_and_preserves_prefix", func(t *testing.T) {
		toks := ParseShell(`wsl -u root -- bash -c "echo hi | cat"`, ShellDialectPowerShell).Tokens
		res := UnwrapCommand(toks, nil, "")
		if res.InnerDialect != ShellDialectPOSIX {
			t.Fatalf("InnerDialect = %q, want %q", res.InnerDialect, ShellDialectPOSIX)
		}
		if !slices.Contains(res.WrapperPrefix, "wsl") || !slices.Contains(res.WrapperPrefix, "root") {
			t.Fatalf("WrapperPrefix = %v, want wsl and root preserved", res.WrapperPrefix)
		}
		if len(res.Tokens) == 0 || res.Tokens[0].Value != "echo" {
			t.Fatalf("unwrapped tokens = %+v, want leading echo", res.Tokens)
		}
	})

	t.Run("wsl_bubbles_inner_posix_error", func(t *testing.T) {
		toks := ParseShell(`wsl -- bash -c "echo 'unclosed"`, ShellDialectPowerShell).Tokens
		res := UnwrapCommand(toks, nil, "")
		if res.InnerDialect != ShellDialectPOSIX {
			t.Fatalf("InnerDialect = %q, want %q", res.InnerDialect, ShellDialectPOSIX)
		}
		if !hasDiagnostic(res.Diagnostics, AmbiguityUnclosedQuote, AmbiguitySeverityError) {
			t.Fatalf("expected inner unclosed_quote diagnostic, got %+v", res.Diagnostics)
		}
	})

	t.Run("pwsh_switches_to_powershell", func(t *testing.T) {
		toks := ParseShell(`pwsh -NoProfile -Command "Write-Output 'it''s ok'"`, ShellDialectPOSIX).Tokens
		res := UnwrapCommand(toks, nil, "")
		if res.InnerDialect != ShellDialectPowerShell {
			t.Fatalf("InnerDialect = %q, want %q", res.InnerDialect, ShellDialectPowerShell)
		}
		for _, d := range res.Diagnostics {
			if d.Severity == AmbiguitySeverityError {
				t.Fatalf("unexpected inner lex error: %+v", res.Diagnostics)
			}
		}
	})

	t.Run("pwsh_encoded_command_opaque", func(t *testing.T) {
		toks := ParseShell(`pwsh -EncodedCommand ZQBjAGgAbwA=`, ShellDialectPowerShell).Tokens
		res := UnwrapCommand(toks, nil, "")
		if !hasDiagnostic(res.Diagnostics, AmbiguityDynamicScript, AmbiguitySeverityOpaque) {
			t.Fatalf("expected dynamic_script opaque diagnostic, got %+v", res.Diagnostics)
		}
	})
}

func TestExtractRawCommandTokensIncludesScript(t *testing.T) {
	u := map[string]any{"script": "echo hello"}
	toks := extractRawCommandTokens(u)
	if len(toks) < 2 || toks[0].Value != "echo" || toks[1].Value != "hello" {
		t.Fatalf("extractRawCommandTokens(script) = %+v, want [echo hello]", toks)
	}
}

func TestExtractExecAnalysisContract(t *testing.T) {
	t.Run("clean_powershell_here_string_ok", func(t *testing.T) {
		ctx := GuardContext{Cwd: `C:\repo`, ExecTools: []string{"run_command"}, IsWindows: true}
		args := map[string]any{"command": "tool_a -m @'\ndon't | break\n'@"}
		an := ExtractExecAnalysis(args, ctx)
		if an.ParseStatus != "ok" {
			t.Fatalf("ParseStatus = %q, want %q (diags=%+v)", an.ParseStatus, "ok", an.Diagnostics)
		}
		if an.ParseAmbiguous != (an.HasLexError || an.HasOpaque) {
			t.Fatalf("invariant violated: ParseAmbiguous=%v HasLexError=%v HasOpaque=%v", an.ParseAmbiguous, an.HasLexError, an.HasOpaque)
		}
		if an.ParseAmbiguous {
			t.Fatalf("expected ParseAmbiguous=false for valid here-string")
		}
		if len(an.RawCommands) != 1 || !strings.Contains(an.RawCommands[0], "tool_a") {
			t.Fatalf("RawCommands = %q, want command string", an.RawCommands)
		}
		if len(an.Segments) != 1 {
			t.Fatalf("len(Segments) = %d, want 1", len(an.Segments))
		}
	})

	t.Run("lex_error_sets_ambiguous", func(t *testing.T) {
		ctx := GuardContext{Cwd: "/tmp", ExecTools: []string{"run_command"}}
		an := ExtractExecAnalysis(map[string]any{"script": "echo 'unclosed"}, ctx)
		if an.ParseStatus != "ambiguous" {
			t.Fatalf("ParseStatus = %q, want %q", an.ParseStatus, "ambiguous")
		}
		if !an.HasLexError || !an.ParseAmbiguous {
			t.Fatalf("expected HasLexError=true and ParseAmbiguous=true, got %+v", an)
		}
		if len(an.RawCommands) != 1 || an.RawCommands[0] != "echo 'unclosed" {
			t.Fatalf("RawCommands = %q, want script value", an.RawCommands)
		}
	})

	t.Run("opaque_only_sets_opaque_and_ambiguous_true", func(t *testing.T) {
		ctx := GuardContext{Cwd: `C:\repo`, ExecTools: []string{"run_command"}, IsWindows: true}
		an := ExtractExecAnalysis(map[string]any{"command": "tool_a --% \"tail"}, ctx)
		if an.ParseStatus != "opaque" {
			t.Fatalf("ParseStatus = %q, want %q", an.ParseStatus, "opaque")
		}
		if an.HasLexError {
			t.Fatalf("expected HasLexError=false for stop-parsing tail, got %+v", an.Diagnostics)
		}
		if !an.HasOpaque || !an.ParseAmbiguous {
			t.Fatalf("expected HasOpaque=true and ParseAmbiguous=true, got %+v", an)
		}
		if an.ParseAmbiguous != (an.HasLexError || an.HasOpaque) {
			t.Fatalf("invariant violated: ParseAmbiguous=%v HasLexError=%v HasOpaque=%v", an.ParseAmbiguous, an.HasLexError, an.HasOpaque)
		}
	})

	t.Run("segments_expose_subexpr_backtick_raw_tokens_wrapper_prefix", func(t *testing.T) {
		ctx := GuardContext{Cwd: "/tmp", ExecTools: []string{"run_command"}}
		an := ExtractExecAnalysis(map[string]any{"command": "echo $(date) && echo `date`"}, ctx)
		if len(an.Segments) != 2 {
			t.Fatalf("len(Segments) = %d, want 2 (%+v)", len(an.Segments), an.Segments)
		}
		if !an.Segments[0].HasSubexpr {
			t.Fatalf("Segments[0].HasSubexpr = false, want true")
		}
		if !an.Segments[1].HasBacktick {
			t.Fatalf("Segments[1].HasBacktick = false, want true")
		}

		wslAn := ExtractExecAnalysis(map[string]any{"command": `wsl -u root -- bash -c "ls"`}, ctx)
		if len(wslAn.Segments) != 1 {
			t.Fatalf("len(wslAn.Segments) = %d, want 1", len(wslAn.Segments))
		}
		seg := wslAn.Segments[0]
		if !slices.Contains(seg.WrapperPrefix, "wsl") {
			t.Fatalf("WrapperPrefix = %v, want wsl", seg.WrapperPrefix)
		}
		if len(seg.RawTokens) == 0 || seg.RawTokens[0] != "wsl" {
			t.Fatalf("RawTokens = %v, want leading wsl", seg.RawTokens)
		}
	})
}

func TestSlice1bAutoReviewRegressions(t *testing.T) {
	t.Run("pwsh_multi_token_command_preserves_single_quote", func(t *testing.T) {
		toks := ParseShell(`pwsh -NoProfile -Command Write-Output "it's ok"`, ShellDialectPOSIX).Tokens
		res := UnwrapCommand(toks, nil, "")
		if res.InnerDialect != ShellDialectPowerShell {
			t.Fatalf("InnerDialect = %q, want powershell", res.InnerDialect)
		}
		if len(res.Tokens) < 2 || res.Tokens[1].Value != "it's ok" {
			t.Fatalf("tokens = %+v, want second token %q", res.Tokens, "it's ok")
		}
	})

	t.Run("pwsh_attached_encoded_command_opaque", func(t *testing.T) {
		for _, cmd := range []string{`pwsh -EncodedCommand:ZQBjAGgAbwA=`, `pwsh -enc=ZQBjAGgAbwA=`} {
			toks := ParseShell(cmd, ShellDialectPowerShell).Tokens
			res := UnwrapCommand(toks, nil, "")
			if !hasDiagnostic(res.Diagnostics, AmbiguityDynamicScript, AmbiguitySeverityOpaque) {
				t.Fatalf("%s: expected dynamic_script opaque diagnostic, got %+v", cmd, res.Diagnostics)
			}
		}
	})

	t.Run("exec_analysis_propagates_wrapper_prefix_across_pipe", func(t *testing.T) {
		ctx := GuardContext{Cwd: "/tmp", ExecTools: []string{"run_command"}}
		an := ExtractExecAnalysis(map[string]any{"command": `wsl -u root -- bash -c "echo hi | cat"`}, ctx)
		if len(an.Segments) != 2 {
			t.Fatalf("len(Segments) = %d, want 2 (%+v)", len(an.Segments), an.Segments)
		}
		for i, seg := range an.Segments {
			if !slices.Equal(seg.WrapperPrefix, []string{"wsl", "-u", "root", "--"}) {
				t.Fatalf("Segments[%d].WrapperPrefix = %v, want [wsl -u root --]", i, seg.WrapperPrefix)
			}
		}
	})
}

func TestQuoteForJoinPSMetacharacters(t *testing.T) {
	t.Run("single_quote_without_spaces", func(t *testing.T) {
		toks := ParseShell(`pwsh -NoProfile -Command Write-Output "don't"`, ShellDialectPOSIX).Tokens
		res := UnwrapCommand(toks, nil, "")
		if hasDiagnostic(res.Diagnostics, AmbiguityUnclosedQuote, "") {
			t.Fatalf("unexpected unclosed_quote diagnostic: %+v", res.Diagnostics)
		}
		if len(res.Tokens) < 2 || res.Tokens[1].Value != "don't" {
			t.Fatalf("tokens = %+v, want second token %q", res.Tokens, "don't")
		}
	})

	t.Run("semicolon_without_spaces_stays_single_token", func(t *testing.T) {
		toks := ParseShell(`pwsh -NoProfile -Command Write-Output "a;b"`, ShellDialectPOSIX).Tokens
		res := UnwrapCommand(toks, nil, "")
		if len(res.Tokens) != 2 || res.Tokens[1].Value != "a;b" {
			t.Fatalf("tokens = %+v, want [Write-Output a;b]", res.Tokens)
		}
	})

	t.Run("hash_comment_token_preserved", func(t *testing.T) {
		toks := ParseShell(`pwsh -NoProfile -Command Write-Output '#tag'`, ShellDialectPOSIX).Tokens
		res := UnwrapCommand(toks, nil, "")
		if len(res.Diagnostics) != 0 {
			t.Fatalf("unexpected diagnostics: %+v", res.Diagnostics)
		}
		if len(res.Tokens) != 2 || res.Tokens[1].Value != "#tag" {
			t.Fatalf("tokens = %+v, want [Write-Output #tag]", res.Tokens)
		}
	})

	t.Run("stop_parsing_token_preserved", func(t *testing.T) {
		toks := ParseShell(`pwsh -NoProfile -Command Write-Output '--%' extra`, ShellDialectPOSIX).Tokens
		res := UnwrapCommand(toks, nil, "")
		if hasDiagnostic(res.Diagnostics, AmbiguityStopParsing, "") {
			t.Fatalf("unexpected stop_parsing diagnostic: %+v", res.Diagnostics)
		}
		if len(res.Tokens) != 3 || res.Tokens[1].Value != "--%" || res.Tokens[2].Value != "extra" {
			t.Fatalf("tokens = %+v, want [Write-Output --%% extra]", res.Tokens)
		}
	})

	t.Run("unicode_dash_token_no_diagnostic", func(t *testing.T) {
		toks := ParseShell("pwsh -NoProfile -Command Write-Output –flag", ShellDialectPOSIX).Tokens
		res := UnwrapCommand(toks, nil, "")
		if hasDiagnostic(res.Diagnostics, AmbiguityUnicodeQuoteOrDash, "") {
			t.Fatalf("unexpected unicode_quote_or_dash diagnostic: %+v", res.Diagnostics)
		}
		if len(res.Tokens) != 2 || res.Tokens[1].Value != "–flag" {
			t.Fatalf("tokens = %+v, want [Write-Output –flag]", res.Tokens)
		}
	})
}
