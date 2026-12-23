package core

import (
	"slices"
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
