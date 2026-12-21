package web_test

import (
	"regexp"
	"strings"
	"testing"
)

var (
	reEntityInspectorExport = regexp.MustCompile(`export\s+(?:function|const)\s+(?:EntityInspector|renderEntityInspector)\b`)
	reFileViewerMarkdown    = regexp.MustCompile(`kind\s*:\s*["']markdown["']`)
	reFileViewerJSON        = regexp.MustCompile(`kind\s*:\s*["']json["']`)
	reStaleReqGuard         = regexp.MustCompile(`(!==?\s*reqId|reqId\s*!==?)`)
	reTabBranch             = regexp.MustCompile(`\b(switch\s*\(|if\s*\([^)]*(?:tab|active)\s*===?)`)
)

// extractJSFuncBody returns the brace-delimited body of a named JS function or arrow const.
func extractJSFuncBody(t *testing.T, src, name string) string {
	t.Helper()
	reDecl := regexp.MustCompile(`(?:(?:async\s+)?function\s+` + regexp.QuoteMeta(name) + `\s*\([^)]*\)\s*\{|(?:const|let|var)\s+` + regexp.QuoteMeta(name) + `\s*=\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z0-9_$]+)\s*=>\s*\{)`)
	loc := reDecl.FindStringIndex(src)
	if loc == nil {
		t.Fatalf("web/dist/entity-inspector.js missing %s() function", name)
	}
	openIdx := loc[1] - 1
	depth := 0
	var quote byte
	escaped := false
	for i := openIdx; i < len(src); i++ {
		c := src[i]
		if quote != 0 {
			if escaped {
				escaped = false
				continue
			}
			if c == '\\' {
				escaped = true
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '"', '\'', '`':
			quote = c
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return src[openIdx+1 : i]
			}
		}
	}
	t.Fatalf("web/dist/entity-inspector.js has unterminated %s() function body", name)
	return ""
}

func TestEntityInspectorContract(t *testing.T) {
	src := readDistFile(t, "entity-inspector.js")

	if !reEntityInspectorExport.MatchString(src) {
		t.Errorf("web/dist/entity-inspector.js must export EntityInspector or renderEntityInspector")
	}

	requiredTokens := []string{
		"dg-ei",
		"dg-ei-body",
		"Tabs(",
		"FileViewer(",
		"U.appFilesView(",
		`"README"`,
		`"Rules"`,
		`"Skill"`,
		`"Settings"`,
		`"Files"`,
		`"Open on GitHub"`,
		"githubUrl",
		"/api/v1/apps/",
		"/api/v1/store/readme",
	}
	for _, want := range requiredTokens {
		if !strings.Contains(src, want) {
			t.Errorf("web/dist/entity-inspector.js missing required contract token %q", want)
		}
	}

	if !reFileViewerMarkdown.MatchString(src) {
		t.Errorf("web/dist/entity-inspector.js must render README/Rules/Skill with FileViewer kind \"markdown\"")
	}
	if !reFileViewerJSON.MatchString(src) {
		t.Errorf("web/dist/entity-inspector.js must render Settings with FileViewer kind \"json\"")
	}
	if m := reNullInReplaceChildren.FindString(src); m != "" {
		t.Errorf("web/dist/entity-inspector.js passes nullable ternary directly to replaceChildren (renders literal 'null'): %s", m)
	}
}

func TestEntityInspectorDrawBodyAdvancesReqIdOnEveryTabSwitch(t *testing.T) {
	src := readDistFile(t, "entity-inspector.js")

	if !reStaleReqGuard.MatchString(src) {
		t.Errorf("web/dist/entity-inspector.js must discard stale async responses by checking reqId")
	}

	drawBody := extractJSFuncBody(t, src, "drawBody")

	reqLoc := reReqIdAdvance.FindStringIndex(drawBody)
	if reqLoc == nil {
		t.Fatalf("web/dist/entity-inspector.js drawBody() must advance reqId on every tab switch")
	}

	dispatches := []string{"renderDoc(", "FileViewer(", "U.appFilesView("}
	firstDispatch := -1
	for _, d := range dispatches {
		if idx := strings.Index(drawBody, d); idx >= 0 {
			if firstDispatch < 0 || idx < firstDispatch {
				firstDispatch = idx
			}
		}
	}
	if firstDispatch < 0 {
		t.Fatalf("web/dist/entity-inspector.js drawBody() must dispatch to renderDoc() or tab renderers")
	}
	if reqLoc[0] >= firstDispatch {
		t.Errorf("web/dist/entity-inspector.js drawBody() must advance reqId before dispatching to renderDoc() or tab renderers")
	}
	if branchLoc := reTabBranch.FindStringIndex(drawBody); branchLoc != nil && reqLoc[0] >= branchLoc[0] {
		t.Errorf("web/dist/entity-inspector.js drawBody() must advance reqId unconditionally before tab selection branches")
	}
}

func TestEntityInspectorClearsMemoizedIndexOnFailure(t *testing.T) {
	src := readDistFile(t, "entity-inspector.js")
	body := extractJSFuncBody(t, src, "ensureAppIndex")

	if !strings.Contains(body, "appIndexPromise = null") {
		t.Errorf("ensureAppIndex() must clear appIndexPromise = null on fetch failure so subsequent tab selections retry")
	}
	if strings.Contains(body, ".catch(() => [])") {
		t.Errorf("ensureAppIndex() must not memoize a failed fetch as an empty file list")
	}

	renderDocBody := extractJSFuncBody(t, src, "renderDoc")
	if idx := strings.LastIndex(renderDocBody, ".catch("); idx >= 0 {
		if strings.Contains(renderDocBody[idx:], "attemptedDocs.add(") {
			t.Errorf("renderDoc() must not mark attemptedDocs on fetch failure")
		}
	}

	renderSettingsBody := extractJSFuncBody(t, src, "renderSettings")
	if idx := strings.LastIndex(renderSettingsBody, ".catch("); idx >= 0 {
		if strings.Contains(renderSettingsBody[idx:], "attemptedSettings = true") {
			t.Errorf("renderSettings() must not mark attemptedSettings = true on fetch failure")
		}
	}
}
