package core

import (
	"regexp"
	"strings"
	"sync"
)

var (
	leadDotRelRe    = regexp.MustCompile(`^(?:\./)+`)
	diffGlobTokenRe = regexp.MustCompile(`\*\*/|\*\*|\*|\?|.`)
	globTokMap      = map[string]string{"**/": "(?:.+/)?", "**": ".*", "*": "[^/]*", "?": "[^/]"}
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

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
