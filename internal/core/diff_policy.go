package core

import (
	"regexp"
	"strconv"
	"strings"
	"sync"
)

var (
	hunkHeaderRe    = regexp.MustCompile(`^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@`)
	gitDiffHdrRe    = regexp.MustCompile(`^diff --git (?:"([^"]+)"|(a/.+?)) (?:"([^"]+)"|(b/.+))$`)
	leadDotRelRe    = regexp.MustCompile(`^(?:\./)+`)
	diffGlobTokenRe = regexp.MustCompile(`\*\*/|\*\*|\*|\?|.`)
	globTokMap      = map[string]string{"**/": "(?:.+/)?", "**": ".*", "*": "[^/]*", "?": "[^/]"}
	gitEscMap       = map[byte]byte{'n': '\n', 'r': '\r', 't': '\t', '\\': '\\', '"': '"'}
	globCache       sync.Map
)

func normDiffPath(path string) string {
	return strings.TrimLeft(leadDotRelRe.ReplaceAllString(strings.TrimSpace(strings.ReplaceAll(path, `\`, "/")), ""), "/")
}

func compileGlobRe(pat string) *regexp.Regexp {
	if cached, ok := globCache.Load(pat); ok {
		return cached.(*regexp.Regexp)
	}
	var b strings.Builder
	b.WriteByte('^')
	for _, tok := range diffGlobTokenRe.FindAllString(pat, -1) {
		if repl, ok := globTokMap[tok]; ok {
			b.WriteString(repl)
		} else {
			b.WriteString(regexp.QuoteMeta(tok))
		}
	}
	b.WriteByte('$')
	compiled := regexp.MustCompile(b.String())
	globCache.Store(pat, compiled)
	return compiled
}

// MatchGlob reports whether path matches a normalized glob pattern.
func MatchGlob(path, pattern string) bool {
	norm, pat := normDiffPath(path), normDiffPath(pattern)
	target := norm
	if !strings.Contains(pat, "/") {
		if idx := strings.LastIndexByte(norm, '/'); idx >= 0 {
			target = norm[idx+1:]
		}
	}
	return compileGlobRe(pat).MatchString(target)
}

func unquoteGitPath(raw string, stripAB bool) string {
	text, _, _ := strings.Cut(strings.TrimSpace(raw), "\t")
	if len(text) >= 2 && text[0] == '"' && text[len(text)-1] == '"' {
		in := text[1 : len(text)-1]
		buf := make([]byte, 0, len(in))
		for i := 0; i < len(in); i++ {
			if in[i] != '\\' || i+1 >= len(in) {
				buf = append(buf, in[i])
				continue
			}
			if i+3 < len(in) && in[i+1] >= '0' && in[i+1] <= '7' {
				if v, err := strconv.ParseUint(in[i+1:i+4], 8, 8); err == nil {
					buf, i = append(buf, byte(v)), i+3
					continue
				}
			}
			if b, ok := gitEscMap[in[i+1]]; ok {
				buf = append(buf, b)
			} else {
				buf = append(buf, '\\', in[i+1])
			}
			i++
		}
		text = string(buf)
	}
	if stripAB && (strings.HasPrefix(text, "a/") || strings.HasPrefix(text, "b/")) {
		return text[2:]
	}
	return text
}

type diffFileState struct {
	ho, hn, old, new, prev, status string
	add, del, bytes                int
	lines                          []string
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

func atoiOr(s string, def int) int {
	if v, err := strconv.Atoi(s); err == nil && s != "" {
		return v
	}
	return def
}

// ParseUnifiedDiff parses a unified git diff into ChangedFile records.
func ParseUnifiedDiff(diffText string) []ChangedFile {
	if diffText == "" {
		return nil
	}
	var files []ChangedFile
	var cur *diffFileState
	inHunk, oldRem, newRem := false, 0, 0
	push := func(ho, hn string) *diffFileState {
		if cur != nil {
			if path := firstNonEmpty(cur.new, cur.old, cur.hn, cur.ho); path != "" {
				var prev *string
				if cur.prev != "" {
					p := normDiffPath(cur.prev)
					prev = &p
				}
				files = append(files, ChangedFile{
					Path: normDiffPath(path), Additions: cur.add, Deletions: cur.del,
					AddedBytes: cur.bytes, Status: cur.status, PreviousPath: prev,
					Patch: strings.Join(cur.lines, "\n"),
				})
			}
		}
		inHunk, oldRem, newRem, cur = false, 0, 0, &diffFileState{ho: ho, hn: hn, status: "modified"}
		return cur
	}
	for _, line := range strings.Split(strings.TrimSuffix(diffText, "\n"), "\n") {
		switch {
		case strings.HasPrefix(line, "diff --git "):
			var ho, hn string
			if m := gitDiffHdrRe.FindStringSubmatch(line); m != nil {
				ho, hn = unquoteGitPath(firstNonEmpty(m[1], m[2]), true), unquoteGitPath(firstNonEmpty(m[3], m[4]), true)
			}
			rec := push(ho, hn)
			rec.lines = append(rec.lines, line)
		case strings.HasPrefix(line, "@@ ") && cur != nil:
			oldRem, newRem, inHunk = 1, 1, true
			if hm := hunkHeaderRe.FindStringSubmatch(line); hm != nil {
				oldRem, newRem = atoiOr(hm[2], 1), atoiOr(hm[4], 1)
			}
			cur.lines = append(cur.lines, line)
		case inHunk && cur != nil:
			cur.lines = append(cur.lines, line)
			if strings.HasPrefix(line, "+") {
				cur.add, cur.bytes, newRem = cur.add+1, cur.bytes+len(line[1:]), newRem-1
			} else if strings.HasPrefix(line, "-") {
				cur.del, oldRem = cur.del+1, oldRem-1
			} else if strings.HasPrefix(line, " ") || line == "" {
				oldRem, newRem = oldRem-1, newRem-1
			}
			inHunk = oldRem > 0 || newRem > 0
		case strings.HasPrefix(line, "--- "):
			needNew := cur == nil
			for i := 0; !needNew && i < len(cur.lines); i++ {
				needNew = strings.HasPrefix(cur.lines[i], "@@ ") || strings.HasPrefix(cur.lines[i], "--- ")
			}
			if needNew {
				push("", "")
			}
			if raw := strings.TrimSpace(line[4:]); !strings.HasPrefix(raw, "/dev/null") {
				cur.old = unquoteGitPath(raw, true)
			}
			cur.lines = append(cur.lines, line)
		case cur != nil:
			cur.lines = append(cur.lines, line)
			switch {
			case strings.HasPrefix(line, "+++ "):
				if raw := strings.TrimSpace(line[4:]); strings.HasPrefix(raw, "/dev/null") {
					cur.status = "removed"
				} else {
					cur.new = unquoteGitPath(raw, true)
				}
			case strings.HasPrefix(line, "new file mode "):
				cur.status = "added"
			case strings.HasPrefix(line, "deleted file mode "):
				cur.status = "removed"
			case strings.HasPrefix(line, "rename from "), strings.HasPrefix(line, "copy from "),
				strings.HasPrefix(line, "rename to "), strings.HasPrefix(line, "copy to "):
				if p := strings.SplitN(line, " ", 3); len(p) == 3 {
					cur.status = map[string]string{"rename": "renamed", "copy": "copied"}[p[0]]
					if val := unquoteGitPath(p[2], false); p[1] == "from" {
						cur.prev = val
					} else {
						cur.new = val
					}
				}
			}
		}
	}
	push("", "")
	return files
}
