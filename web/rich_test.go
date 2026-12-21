package web_test

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/hanzhad/delivery-gate/internal/runtime"
	"github.com/hanzhad/delivery-gate/internal/server"
	"github.com/hanzhad/delivery-gate/web"
)

func TestWave2BRichModuleLintsAndCSP(t *testing.T) {
	files := []string{
		"rich.js",
		"tokens.css",
		"kit.css",
		"kit.js",
		"app.js",
		"screens/projects.js",
		"screens/global.js",
	}
	distFS := web.DistFS()
	for _, rel := range files {
		t.Run("lint/"+rel, func(t *testing.T) {
			src := readDistFile(t, rel)
			if errs := lintWebFile(rel, src); len(errs) > 0 {
				t.Errorf("web/dist/%s lint violations: %v", rel, errs)
			}
			if _, err := fs.Stat(distFS, rel); err != nil {
				t.Errorf("web.DistFS() missing %s: %v", rel, err)
			}
		})
	}

	home := t.TempDir()
	state := t.TempDir()
	srv, err := server.New(server.Options{
		Env: runtime.RuntimeEnv{HomeDir: home, StateDir: state},
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/rich.js", nil)
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /rich.js status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Content-Security-Policy"); got != server.StrictCSP {
		t.Errorf("GET /rich.js CSP = %q, want %q", got, server.StrictCSP)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "javascript") {
		t.Errorf("GET /rich.js Content-Type = %q, want javascript", ct)
	}
	if !strings.Contains(rec.Body.String(), "export function JsonView") {
		t.Errorf("GET /rich.js missing export function JsonView")
	}
}

func TestWave2BSyntaxTokensWCAGContrast(t *testing.T) {
	tokensCSS := readDistFile(t, "tokens.css")
	light, dark := parseThemeBlocks(tokensCSS)

	synTokens := []string{
		"syn-key", "syn-str", "syn-num", "syn-kw", "syn-bool", "syn-com", "syn-punc",
	}
	for themeName, palette := range map[string]map[string]string{"light": light, "dark": dark} {
		bg := palette["surface-container"]
		if bg == "" {
			t.Fatalf("%s missing surface-container token", themeName)
		}
		for _, tok := range synTokens {
			fg := palette[tok]
			if fg == "" {
				t.Errorf("%s missing syntax token --%s", themeName, tok)
				continue
			}
			if ratio := contrastRatio(bg, fg); ratio < 4.5 {
				t.Errorf("%s syntax token --%s (%s on %s) contrast = %.2f:1, want >= 4.5:1", themeName, tok, fg, bg, ratio)
			}
		}
	}

	kitCSS := readDistFile(t, "kit.css")
	for _, cls := range []string{
		".dg-tok-key", ".dg-tok-str", ".dg-tok-num", ".dg-tok-kw", ".dg-tok-bool", ".dg-tok-com", ".dg-tok-punc",
		".dg-md-anchor", ".dg-md-table", ".dg-md-hr", ".dg-json-link",
	} {
		if !strings.Contains(kitCSS, cls) {
			t.Errorf("web/dist/kit.css missing class %s", cls)
		}
	}
}

func TestWave2BMarkdownAndHighlightingContracts(t *testing.T) {
	richJS := readDistFile(t, "rich.js")
	wants := []string{
		"export function highlightCode",
		"export function renderMarkdown",
		"export function JsonView",
		"scrollIntoView",
		"dg-md-anchor",
		"dg-md-table",
		"thead",
		"tbody",
		"blockquote",
		"hr",
		"ol",
		"ul",
		"strong",
		"em",
		"target",
		"_blank",
		"noopener noreferrer",
		"dg://",
		".md",
		"javascript:",
		"dg-tok-key",
		"dg-tok-str",
		"dg-tok-num",
		"dg-tok-kw",
		"dg-tok-bool",
		"dg-tok-com",
		"dg-tok-punc",
		"json",
		"bash",
		"yaml",
		"go",
	}
	for _, w := range wants {
		if !strings.Contains(richJS, w) {
			t.Errorf("web/dist/rich.js missing expected contract token %q", w)
		}
	}

	kitJS := readDistFile(t, "kit.js")
	for _, w := range []string{`./rich.js`, "highlightCode", "renderMarkdown"} {
		if !strings.Contains(kitJS, w) {
			t.Errorf("web/dist/kit.js missing rich.js integration %q", w)
		}
	}
}

func TestWave2BJsonViewDrillDownWiring(t *testing.T) {
	richJS := readDistFile(t, "rich.js")
	for _, w := range []string{"dg-json-link", "presets", "apps", "roles", "#/projects/", "/item/", "#/store/"} {
		if !strings.Contains(richJS, w) {
			t.Errorf("web/dist/rich.js missing JSON drill-down token %q", w)
		}
	}

	projJS := readDistFile(t, "screens/projects.js")
	if !strings.Contains(projJS, "EntityInspector") {
		t.Errorf("web/dist/screens/projects.js must wire EntityInspector for FileViewer/JsonView drill-down")
	}

	globalJS := readDistFile(t, "screens/global.js")
	if !strings.Contains(globalJS, "EntityInspector") {
		t.Errorf("web/dist/screens/global.js must wire EntityInspector (via FileViewer/JsonView)")
	}
}

func TestWave2BMarkdownSameIndentListSwitching(t *testing.T) {
	richJS := readDistFile(t, "rich.js")
	want := "indent < listStack[listStack.length - 1].indent || (indent === listStack[listStack.length - 1].indent && listStack[listStack.length - 1].tag !== tag)"
	if !strings.Contains(richJS, want) {
		t.Errorf("web/dist/rich.js listStack pop loop must pop same-indent mismatched ul/ol lists so they render as siblings")
	}
}

func TestJsonViewBareModeContract(t *testing.T) {
	richJS := readDistFile(t, "rich.js")
	if !regexp.MustCompile(`export\s+function\s+JsonView\([^)]*\bbare\b`).MatchString(richJS) {
		t.Errorf("web/dist/rich.js JsonView signature must accept a bare option")
	}
	idx := strings.Index(richJS, "export function JsonView(")
	if idx < 0 {
		t.Fatalf("web/dist/rich.js missing export function JsonView")
	}
	body := richJS[idx:]
	if !strings.Contains(body, "dg-fv-pre") {
		t.Errorf("web/dist/rich.js JsonView bare mode must render a dg-fv-pre container")
	}
}
