package core

import "strings"

type posixHeredoc struct {
	delim     string
	stripTabs bool
	quoted    bool
	offset    int
}

func readHeredocDelim(text string, pos int) (string, bool, int) {
	n := len(text)
	for pos < n && (text[pos] == ' ' || text[pos] == '\t') {
		pos++
	}
	var db strings.Builder
	quoted := false
	for pos < n && !strings.ContainsRune(" \t\r\n;|&<>", rune(text[pos])) {
		if text[pos] == '\'' || text[pos] == '"' {
			qc := text[pos]
			quoted = true
			pos++
			for pos < n && text[pos] != qc {
				db.WriteByte(text[pos])
				pos++
			}
			if pos < n {
				pos++
			}
		} else if text[pos] == '\\' && pos+1 < n {
			quoted = true
			db.WriteByte(text[pos+1])
			pos += 2
		} else {
			db.WriteByte(text[pos])
			pos++
		}
	}
	return db.String(), quoted, pos
}

// parseShellPOSIX lexes POSIX/Bash command strings including heredocs, $'...', comments, and $(...) nesting.
func parseShellPOSIX(text string) ShellParseResult {
	res := ShellParseResult{Dialect: ShellDialectPOSIX}
	var buf strings.Builder
	var quoted, winPath, tokSub, tokBT, hasTok bool
	var heredocs []posixHeredoc
	flush := func() {
		if hasTok || buf.Len() > 0 || quoted {
			res.Tokens = append(res.Tokens, ShellToken{Value: buf.String(), Quoted: quoted, Kind: TokenWord, HasSubexpr: tokSub, HasBacktick: tokBT})
			buf.Reset()
			quoted, winPath, tokSub, tokBT, hasTok = false, false, false, false, false
		}
	}
	addDiag := func(kind ShellAmbiguityKind, sev ShellAmbiguitySeverity, off int) {
		res.Diagnostics = append(res.Diagnostics, ShellParseDiagnostic{Kind: kind, Severity: sev, Dialect: ShellDialectPOSIX, Offset: off})
	}
	n := len(text)
	consumeHeredocs := func(pos int) int {
		for _, hd := range heredocs {
			var body strings.Builder
			closed := false
			for pos < n {
				end := strings.IndexByte(text[pos:], '\n')
				var line string
				if end < 0 {
					line, pos = text[pos:], n
				} else {
					line, pos = text[pos:pos+end], pos+end+1
				}
				cmp := strings.TrimSuffix(line, "\r")
				if hd.stripTabs {
					cmp = strings.TrimLeft(cmp, "\t")
				}
				if cmp == hd.delim {
					closed = true
					break
				}
				body.WriteString(line)
				body.WriteByte('\n')
			}
			if !closed {
				addDiag(AmbiguityUnclosedHeredoc, AmbiguitySeverityError, hd.offset)
			}
			res.Tokens = append(res.Tokens, ShellToken{Value: body.String(), Quoted: hd.quoted, Kind: TokenHereDocBody})
		}
		heredocs = nil
		return pos
	}
	for i := 0; i < n; {
		ch := text[i]
		if ch == '#' && !hasTok && !quoted {
			if end := strings.IndexByte(text[i:], '\n'); end < 0 {
				i = n
			} else {
				i += end
			}
			continue
		}
		switch {
		case ch == ' ' || ch == '\t' || ch == '\r':
			flush()
			i++
		case ch == '$' && i+1 < n && text[i+1] == '\'':
			quoted, hasTok = true, true
			start, closed := i, false
			for i += 2; i < n; {
				if text[i] == '\\' {
					if i+1 >= n {
						addDiag(AmbiguityTrailingEscape, AmbiguitySeverityError, i)
						i++
						break
					}
					switch text[i+1] {
					case 'n':
						buf.WriteByte('\n')
					case 'r':
						buf.WriteByte('\r')
					case 't':
						buf.WriteByte('\t')
					default:
						buf.WriteByte(text[i+1])
					}
					i += 2
				} else if text[i] == '\'' {
					closed, i = true, i+1
					break
				} else {
					buf.WriteByte(text[i])
					i++
				}
			}
			if !closed {
				addDiag(AmbiguityUnclosedQuote, AmbiguitySeverityError, start)
			}
		case ch == '$' && i+1 < n && text[i+1] == '(':
			res.HasSubexpr, tokSub, hasTok = true, true, true
			next := scanShellSubexpr(text, i, 1, ShellDialectPOSIX, addDiag)
			buf.WriteString(text[i:next])
			i = next
		case ch == '\'' || ch == '"' || (ch == '$' && i+1 < n && text[i+1] == '"'):
			if ch == '$' {
				i++
			}
			qc, start, closed := text[i], i, false
			quoted, hasTok = true, true
			for i++; i < n; {
				if qc == '"' && text[i] == '\\' {
					if i+1 >= n {
						addDiag(AmbiguityTrailingEscape, AmbiguitySeverityError, i)
						i++
						break
					}
					if strings.ContainsRune("\"\\$`\n", rune(text[i+1])) {
						s := buf.String()
						preserve := text[i+1] == '"' && ((guardWinPathQRe.MatchString(s) && strings.Contains(s, `\`)) ||
							(strings.HasPrefix(s, "/") && (i+2 >= n || strings.ContainsRune(" \t\r\n;|&", rune(text[i+2]))) && !strings.Contains(text[i+2:], `"`)))
						if preserve {
							buf.WriteByte(text[i])
							i++
						} else {
							buf.WriteByte(text[i+1])
							i += 2
						}
						continue
					}
				}
				if qc == '"' && text[i] == '$' && i+1 < n && text[i+1] == '(' {
					res.HasSubexpr, tokSub = true, true
					next := scanShellSubexpr(text, i, 1, ShellDialectPOSIX, addDiag)
					buf.WriteString(text[i:next])
					i = next
					continue
				}
				if qc == '"' && text[i] == '`' {
					res.HasBacktick, tokBT = true, true
				}
				if text[i] == qc {
					closed, i = true, i+1
					break
				}
				buf.WriteByte(text[i])
				i++
			}
			if !closed {
				addDiag(AmbiguityUnclosedQuote, AmbiguitySeverityError, start)
			}
		case ch == '`':
			res.HasBacktick, tokBT, hasTok = true, true, true
			start, closed := i, false
			buf.WriteByte('`')
			for i++; i < n; {
				if text[i] == '\\' && i+1 < n && text[i+1] == '`' {
					addDiag(AmbiguityNestedBacktick, AmbiguitySeverityOpaque, i)
					buf.WriteString("\\`")
					i += 2
					continue
				}
				buf.WriteByte(text[i])
				if text[i] == '`' {
					closed, i = true, i+1
					break
				}
				i++
			}
			if !closed {
				addDiag(AmbiguityUnclosedQuote, AmbiguitySeverityError, start)
			}
		case ch == '\\':
			if i+1 >= n {
				addDiag(AmbiguityTrailingEscape, AmbiguitySeverityError, i)
				i++
			} else if !quoted && !winPath && buf.Len() == 0 && text[i+1] == '\\' && i+2 < n && !strings.ContainsRune(" \t\r\n\"';&|><$`\\", rune(text[i+2])) {
				winPath, hasTok = true, true
				buf.WriteString(`\\`)
				i += 2
			} else if winPath || (!quoted && buf.Len() == 2 && isASCIIAlpha(buf.String()[0]) && buf.String()[1] == ':') {
				winPath, hasTok = true, true
				buf.WriteByte(ch)
				i++
			} else if strings.ContainsRune(" \t\"';&|><$`\n\\", rune(text[i+1])) {
				quoted, hasTok = true, true
				buf.WriteByte(text[i+1])
				i += 2
			} else {
				hasTok = true
				buf.WriteByte(ch)
				i++
			}
		case ch == '\n':
			flush()
			res.Tokens = append(res.Tokens, ShellToken{Value: "\n", Kind: TokenOperator})
			i++
			if len(heredocs) > 0 {
				i = consumeHeredocs(i)
			}
		case ch == ';':
			flush()
			res.Tokens = append(res.Tokens, ShellToken{Value: ";", Kind: TokenOperator})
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
			} else if ch == '<' && i+2 < n && text[i+1:i+3] == "<<" {
				res.Tokens = append(res.Tokens, ShellToken{Value: "<<<", Kind: TokenRedir})
				i += 3
			} else if ch == '<' && i+1 < n && text[i+1] == '<' {
				strip := i+2 < n && text[i+2] == '-'
				dPos := i + 2
				if strip {
					dPos++
				}
				delim, dq, next := readHeredocDelim(text, dPos)
				res.Tokens = append(res.Tokens, ShellToken{Value: text[i:dPos], Kind: TokenRedir})
				if delim != "" {
					res.Tokens = append(res.Tokens, ShellToken{Value: delim, Quoted: dq, Kind: TokenWord})
					heredocs = append(heredocs, posixHeredoc{delim: delim, stripTabs: strip, quoted: dq, offset: i})
				}
				i = next
			} else {
				op := string(ch)
				if ch == '>' && i+1 < n && (text[i+1] == '>' || text[i+1] == '|') {
					op = text[i : i+2]
				}
				res.Tokens = append(res.Tokens, ShellToken{Value: fd + op, Kind: TokenRedir})
				i += len(op)
			}
		default:
			buf.WriteByte(ch)
			hasTok, i = true, i+1
		}
	}
	flush()
	if len(heredocs) > 0 {
		consumeHeredocs(n)
	}
	res.Segments = splitShellSegmentsFiltered(res.Tokens)
	return res
}
