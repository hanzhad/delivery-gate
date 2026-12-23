package core

import "strings"

// ShellDialect selects the lexical grammar used by ParseShell.
type ShellDialect string

const (
	ShellDialectAuto       ShellDialect = "auto"
	ShellDialectPOSIX      ShellDialect = "posix"
	ShellDialectPowerShell ShellDialect = "powershell"
	ShellDialectCmd        ShellDialect = "cmd"
)

// ShellTokenKind classifies a lexed shell token.
type ShellTokenKind uint8

const (
	TokenWord ShellTokenKind = iota
	TokenOperator
	TokenRedir
	TokenHereDocBody
	TokenStopParsingTail
)

// ShellAmbiguityKind names a lexical error or statically opaque construct.
type ShellAmbiguityKind string

const (
	AmbiguityUnclosedQuote        ShellAmbiguityKind = "unclosed_quote"
	AmbiguityUnclosedHereString   ShellAmbiguityKind = "unclosed_here_string"
	AmbiguityUnclosedHeredoc      ShellAmbiguityKind = "unclosed_heredoc"
	AmbiguityUnclosedBlockComment ShellAmbiguityKind = "unclosed_block_comment"
	AmbiguityUnclosedSubexpr      ShellAmbiguityKind = "unclosed_subexpr"
	AmbiguityTrailingEscape       ShellAmbiguityKind = "trailing_escape"
	AmbiguityStopParsing          ShellAmbiguityKind = "stop_parsing"
	AmbiguityNestedBacktick       ShellAmbiguityKind = "nested_backtick"
	AmbiguityUnicodeQuoteOrDash   ShellAmbiguityKind = "unicode_quote_or_dash"
	AmbiguityMaxDepthExceeded     ShellAmbiguityKind = "max_depth_exceeded"
	AmbiguityDynamicScript        ShellAmbiguityKind = "dynamic_script"
)

// ShellAmbiguitySeverity distinguishes broken lexical boundaries from opaque constructs.
type ShellAmbiguitySeverity string

const (
	AmbiguitySeverityError  ShellAmbiguitySeverity = "error"
	AmbiguitySeverityOpaque ShellAmbiguitySeverity = "opaque"
)

// ShellParseDiagnostic describes one lexical error or opaque construct.
type ShellParseDiagnostic struct {
	Kind     ShellAmbiguityKind     `json:"kind"`
	Severity ShellAmbiguitySeverity `json:"severity"`
	Dialect  ShellDialect           `json:"dialect"`
	Message  string                 `json:"message,omitempty"`
	Offset   int                    `json:"offset,omitempty"`
}

// ShellParseResult holds tokens, segments, and diagnostics from ParseShell.
type ShellParseResult struct {
	Dialect                 ShellDialect
	Tokens                  []ShellToken
	Segments                []ShellSegment
	Diagnostics             []ShellParseDiagnostic
	HasSubexpr, HasBacktick bool
}

func (r ShellParseResult) hasSev(s ShellAmbiguitySeverity) bool {
	for _, d := range r.Diagnostics {
		if d.Severity == s {
			return true
		}
	}
	return false
}

// HasLexError reports whether any diagnostic is a lexical error.
func (r ShellParseResult) HasLexError() bool { return r.hasSev(AmbiguitySeverityError) }

// HasOpaqueConstruct reports whether any diagnostic marks a statically opaque construct.
func (r ShellParseResult) HasOpaqueConstruct() bool { return r.hasSev(AmbiguitySeverityOpaque) }

const shellMaxNestDepth = 16

// ParseShell lexes a command string using the specified shell dialect.
func ParseShell(text string, dialect ShellDialect) ShellParseResult {
	switch dialect {
	case ShellDialectPowerShell:
		return parseShellPowerShell(text)
	case ShellDialectCmd:
		return parseShellCmd(text)
	default:
		return parseShellPOSIX(text)
	}
}

func splitShellSegmentsFiltered(tokens []ShellToken) []ShellSegment {
	var segs []ShellSegment
	var cur []ShellToken
	var hasSub, hasBT bool
	for _, tok := range tokens {
		if tok.Kind == TokenHereDocBody {
			continue
		}
		if !tok.Quoted && tok.Kind != TokenStopParsingTail && guardShellOps[tok.Value] {
			if len(cur) > 0 {
				segs = append(segs, ShellSegment{Tokens: cur, JoinerAfter: tok.Value, HasSubexpr: hasSub, HasBacktick: hasBT})
				cur, hasSub, hasBT = nil, false, false
			}
			continue
		}
		hasSub, hasBT = hasSub || tok.HasSubexpr, hasBT || tok.HasBacktick
		cur = append(cur, tok)
	}
	if len(cur) > 0 {
		segs = append(segs, ShellSegment{Tokens: cur, HasSubexpr: hasSub, HasBacktick: hasBT})
	}
	return segs
}

func scanShellSubexpr(text string, start, depth int, dialect ShellDialect, addDiag func(ShellAmbiguityKind, ShellAmbiguitySeverity, int)) int {
	n := len(text)
	if depth > shellMaxNestDepth {
		addDiag(AmbiguityMaxDepthExceeded, AmbiguitySeverityOpaque, start)
	}
	esc := byte('\\')
	if dialect == ShellDialectPowerShell {
		esc = '`'
	}
	i, paren := start+2, 1
	for i < n && paren > 0 {
		switch ch := text[i]; ch {
		case esc:
			if i+1 >= n {
				addDiag(AmbiguityTrailingEscape, AmbiguitySeverityError, i)
				return n
			}
			i += 2
		case '\'':
			for i++; i < n; i++ {
				if text[i] == '\'' {
					if dialect == ShellDialectPowerShell && i+1 < n && text[i+1] == '\'' {
						i++
						continue
					}
					i++
					break
				}
			}
		case '"':
			for i++; i < n; {
				if text[i] == esc && i+1 < n {
					i += 2
				} else if text[i] == '$' && i+1 < n && text[i+1] == '(' {
					i = scanShellSubexpr(text, i, depth+1, dialect, addDiag)
				} else if text[i] == '"' {
					if dialect == ShellDialectPowerShell && i+1 < n && text[i+1] == '"' {
						i += 2
						continue
					}
					i++
					break
				} else {
					i++
				}
			}
		case '(':
			paren++
			i++
		case ')':
			paren--
			i++
		case '$':
			if i+1 < n && text[i+1] == '(' {
				i = scanShellSubexpr(text, i, depth+1, dialect, addDiag)
			} else {
				i++
			}
		default:
			i++
		}
	}
	if paren > 0 {
		addDiag(AmbiguityUnclosedSubexpr, AmbiguitySeverityError, start)
	}
	return i
}

func scanRedirFD(buf *strings.Builder, quoted bool, ch byte) string {
	if ch == '>' && !quoted && (buf.String() == "1" || buf.String() == "2") {
		fd := buf.String()
		buf.Reset()
		return fd
	}
	return ""
}

func parseShellCmd(text string) ShellParseResult {
	res := ShellParseResult{Dialect: ShellDialectCmd}
	var buf strings.Builder
	quoted := false
	flush := func() {
		if buf.Len() > 0 || quoted {
			res.Tokens = append(res.Tokens, ShellToken{Value: buf.String(), Quoted: quoted, Kind: TokenWord})
			buf.Reset()
			quoted = false
		}
	}
	for i, n := 0, len(text); i < n; {
		switch ch := text[i]; {
		case ch == ' ' || ch == '\t' || ch == '\r':
			flush()
			i++
		case ch == '"':
			quoted = true
			start := i
			i++
			closed := false
			for ; i < n; i++ {
				if text[i] == '"' {
					closed = true
					i++
					break
				}
				buf.WriteByte(text[i])
			}
			if !closed {
				res.Diagnostics = append(res.Diagnostics, ShellParseDiagnostic{Kind: AmbiguityUnclosedQuote, Severity: AmbiguitySeverityError, Dialect: ShellDialectCmd, Offset: start})
			}
		case ch == '^':
			if i+1 >= n {
				res.Diagnostics = append(res.Diagnostics, ShellParseDiagnostic{Kind: AmbiguityTrailingEscape, Severity: AmbiguitySeverityError, Dialect: ShellDialectCmd, Offset: i})
				i++
			} else {
				quoted = true
				buf.WriteByte(text[i+1])
				i += 2
			}
		case ch == '\n' || ch == '&' || ch == '|':
			flush()
			op := string(ch)
			if (ch == '&' || ch == '|') && i+1 < n && text[i+1] == ch {
				op = text[i : i+2]
			}
			res.Tokens = append(res.Tokens, ShellToken{Value: op, Kind: TokenOperator})
			i += len(op)
		case ch == '<' || ch == '>':
			fd := scanRedirFD(&buf, quoted, ch)
			if fd == "" {
				flush()
			}
			if i+1 < n && text[i+1] == '&' {
				j := i + 2
				for j < n && text[j] >= '0' && text[j] <= '9' {
					j++
				}
				res.Tokens = append(res.Tokens, ShellToken{Value: fd + text[i:j], Kind: TokenRedir})
				i = j
			} else {
				op := string(ch)
				if ch == '>' && i+1 < n && text[i+1] == '>' {
					op = ">>"
				}
				res.Tokens = append(res.Tokens, ShellToken{Value: fd + op, Kind: TokenRedir})
				i += len(op)
			}
		default:
			buf.WriteByte(ch)
			i++
		}
	}
	flush()
	res.Segments = splitShellSegmentsFiltered(res.Tokens)
	return res
}

func parseShellPOSIX(text string) ShellParseResult {
	toks := TokenizeShell(text, true)
	return ShellParseResult{
		Dialect:  ShellDialectPOSIX,
		Tokens:   toks,
		Segments: splitShellSegmentsFiltered(toks),
	}
}
