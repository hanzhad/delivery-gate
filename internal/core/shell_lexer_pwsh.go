package core

import (
	"strings"
	"unicode/utf8"
)

func isPSUnicodeQuoteOrDash(r rune) bool {
	return (r >= '\u2018' && r <= '\u201E') || (r >= '\u2013' && r <= '\u2015')
}

// parseShellPowerShell lexes PowerShell syntax per language spec section 2.3.
func parseShellPowerShell(text string) ShellParseResult {
	res := ShellParseResult{Dialect: ShellDialectPowerShell}
	var buf strings.Builder
	var quoted, tokSub, hasTok bool
	flush := func() {
		if hasTok || buf.Len() > 0 || quoted {
			res.Tokens = append(res.Tokens, ShellToken{Value: buf.String(), Quoted: quoted, Kind: TokenWord, HasSubexpr: tokSub})
			buf.Reset()
			quoted, tokSub, hasTok = false, false, false
		}
	}
	addDiag := func(kind ShellAmbiguityKind, sev ShellAmbiguitySeverity, off int) {
		res.Diagnostics = append(res.Diagnostics, ShellParseDiagnostic{Kind: kind, Severity: sev, Dialect: ShellDialectPowerShell, Offset: off})
	}
	n := len(text)
	for i := 0; i < n; {
		ch := text[i]
		if !hasTok && !quoted && ch == '-' && i+3 <= n && text[i:i+3] == "--%" && (i+3 == n || strings.ContainsRune(" \t\r\n;|&", rune(text[i+3]))) {
			addDiag(AmbiguityStopParsing, AmbiguitySeverityOpaque, i)
			end := strings.IndexByte(text[i:], '\n')
			if end < 0 {
				res.Tokens = append(res.Tokens, ShellToken{Value: text[i:], Kind: TokenStopParsingTail})
				i = n
			} else {
				res.Tokens = append(res.Tokens, ShellToken{Value: text[i : i+end], Kind: TokenStopParsingTail})
				i += end
			}
			continue
		}
		if ch == '<' && i+1 < n && text[i+1] == '#' {
			flush()
			if end := strings.Index(text[i+2:], "#>"); end < 0 {
				addDiag(AmbiguityUnclosedBlockComment, AmbiguitySeverityError, i)
				i = n
			} else {
				i += end + 4
			}
			continue
		}
		if ch == '#' && !hasTok && !quoted {
			if end := strings.IndexByte(text[i:], '\n'); end < 0 {
				i = n
			} else {
				i += end
			}
			continue
		}
		if ch == '@' && i+1 < n && (text[i+1] == '\'' || text[i+1] == '"') {
			qc, j := text[i+1], i+2
			for j < n && (text[j] == ' ' || text[j] == '\t') {
				j++
			}
			if j < n && (text[j] == '\n' || (text[j] == '\r' && j+1 < n && text[j+1] == '\n')) {
				start, closed := i, false
				if text[j] == '\r' {
					j += 2
				} else {
					j++
				}
				quoted, hasTok = true, true
				for j < n {
					if text[j] == qc && j+1 < n && text[j+1] == '@' && (j == 0 || text[j-1] == '\n') {
						closed, j = true, j+2
						break
					}
					if qc == '"' && text[j] == '`' {
						if j+1 >= n {
							addDiag(AmbiguityTrailingEscape, AmbiguitySeverityError, j)
							j++
							break
						}
						buf.WriteByte(text[j+1])
						j += 2
					} else if qc == '"' && text[j] == '$' && j+1 < n && text[j+1] == '(' {
						res.HasSubexpr, tokSub = true, true
						next := scanShellSubexpr(text, j, 1, ShellDialectPowerShell, addDiag)
						buf.WriteString(text[j:next])
						j = next
					} else {
						buf.WriteByte(text[j])
						j++
					}
				}
				if !closed {
					addDiag(AmbiguityUnclosedHereString, AmbiguitySeverityError, start)
				}
				i = j
				continue
			}
		}
		switch {
		case ch == ' ' || ch == '\t' || ch == '\r':
			flush()
			i++
		case ch == '\'' || ch == '"':
			qc, start, closed := ch, i, false
			quoted, hasTok = true, true
			i++
			for i < n {
				if qc == '"' && text[i] == '`' {
					if i+1 >= n {
						addDiag(AmbiguityTrailingEscape, AmbiguitySeverityError, i)
						i++
						break
					}
					if text[i+1] == '\n' {
						i += 2
					} else if text[i+1] == '\r' && i+2 < n && text[i+2] == '\n' {
						i += 3
					} else {
						buf.WriteByte(text[i+1])
						i += 2
					}
				} else if qc == '"' && text[i] == '$' && i+1 < n && text[i+1] == '(' {
					res.HasSubexpr, tokSub = true, true
					next := scanShellSubexpr(text, i, 1, ShellDialectPowerShell, addDiag)
					buf.WriteString(text[i:next])
					i = next
				} else if text[i] == qc {
					if i+1 < n && text[i+1] == qc {
						buf.WriteByte(qc)
						i += 2
					} else {
						closed, i = true, i+1
						break
					}
				} else {
					buf.WriteByte(text[i])
					i++
				}
			}
			if !closed {
				addDiag(AmbiguityUnclosedQuote, AmbiguitySeverityError, start)
			}
		case ch == '`':
			if i+1 >= n {
				addDiag(AmbiguityTrailingEscape, AmbiguitySeverityError, i)
				i++
			} else if text[i+1] == '\n' {
				i += 2
			} else if text[i+1] == '\r' && i+2 < n && text[i+2] == '\n' {
				i += 3
			} else {
				quoted, hasTok = true, true
				buf.WriteByte(text[i+1])
				i += 2
			}
		case ch == '$' && i+1 < n && text[i+1] == '(':
			res.HasSubexpr, tokSub, hasTok = true, true, true
			next := scanShellSubexpr(text, i, 1, ShellDialectPowerShell, addDiag)
			buf.WriteString(text[i:next])
			i = next
		case ch == '\n' || ch == ';':
			flush()
			res.Tokens = append(res.Tokens, ShellToken{Value: string(ch), Kind: TokenOperator})
			i++
		case ch == '&' || ch == '|':
			flush()
			op := string(ch)
			if ch == '&' && i+1 < n && text[i+1] == '>' {
				op = "&>"
			} else if i+1 < n && text[i+1] == ch {
				op = text[i : i+2]
			}
			res.Tokens = append(res.Tokens, ShellToken{Value: op, Kind: TokenOperator})
			i += len(op)
		case ch == '<' || ch == '>':
			fd := scanRedirFD(&buf, quoted, ch)
			if fd == "" {
				flush()
			} else {
				hasTok = false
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
			if ch >= 0x80 {
				r, sz := utf8.DecodeRuneInString(text[i:])
				if isPSUnicodeQuoteOrDash(r) {
					addDiag(AmbiguityUnicodeQuoteOrDash, AmbiguitySeverityOpaque, i)
				}
				buf.WriteString(text[i : i+sz])
				hasTok, i = true, i+sz
			} else {
				buf.WriteByte(ch)
				hasTok, i = true, i+1
			}
		}
	}
	flush()
	res.Segments = splitShellSegmentsFiltered(res.Tokens)
	return res
}
