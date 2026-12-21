package web_test

import (
	"regexp"
	"strings"
	"testing"
)

var (
	reFrontmatterRef   = regexp.MustCompile(`(?i)(frontmatter|dg-md-fm)`)
	reBlockScalarToken = regexp.MustCompile(`\[[>|]{2}\]|["']>[+-]?["']|["']\|[+-]["']`)
	reDLTag            = regexp.MustCompile(`["']dl["']`)
	reDTTag            = regexp.MustCompile(`["']dt["']`)
	reDDTag            = regexp.MustCompile(`["']dd["']`)
	reRawSourceLines   = regexp.MustCompile(`const\s+lines\s*=\s*String\(source\)`)
	reLoopFromZero     = regexp.MustCompile(`for\s*\(\s*let\s+i\s*=\s*0\s*;\s*i\s*<\s*lines\.length\s*;\s*i\+\+\s*\)`)
	reLinesAdvance     = regexp.MustCompile(`lines\s*=\s*lines\.slice\(|lines\.splice\(`)
)

func TestMarkdownFrontmatterParserContract(t *testing.T) {
	richJS := readDistFile(t, "rich.js")

	if errs := lintWebFile("rich.js", richJS); len(errs) > 0 {
		t.Errorf("web/dist/rich.js lint violations: %v", errs)
	}
	if m := reJSInlineStyle.FindString(richJS); m != "" {
		t.Errorf("web/dist/rich.js contains forbidden inline style %q", m)
	}

	if !strings.Contains(richJS, "dg-md-fm") {
		t.Errorf("web/dist/rich.js must render a .dg-md-fm metadata block for YAML frontmatter")
	}
	if !reDLTag.MatchString(richJS) || !reDTTag.MatchString(richJS) || !reDDTag.MatchString(richJS) {
		t.Errorf("web/dist/rich.js must render frontmatter entries as structured dl/dt/dd DOM")
	}
	if strings.Count(richJS, "---") < 2 {
		t.Errorf("web/dist/rich.js must detect leading and closing --- YAML frontmatter delimiters")
	}
	if !reBlockScalarToken.MatchString(richJS) {
		t.Errorf("web/dist/rich.js frontmatter parser must support folded (> / >-) and literal (| / |-) multiline values")
	}

	renderBlock := extractFunctionBlock(t, richJS, "export function renderMarkdown(", "\nfunction drillRouteForValue(")
	if !reFrontmatterRef.MatchString(renderBlock) {
		t.Errorf("web/dist/rich.js renderMarkdown must extract and render leading YAML frontmatter")
	}
}

func TestMarkdownFrontmatterSkipsRawFenceAndParagraphs(t *testing.T) {
	richJS := readDistFile(t, "rich.js")
	renderBlock := extractFunctionBlock(t, richJS, "export function renderMarkdown(", "\nfunction drillRouteForValue(")

	if !reFrontmatterRef.MatchString(renderBlock) {
		t.Errorf("web/dist/rich.js renderMarkdown must handle frontmatter before rendering body lines")
	}
	if reRawSourceLines.MatchString(renderBlock) && reLoopFromZero.MatchString(renderBlock) && !reLinesAdvance.MatchString(renderBlock) {
		t.Errorf("web/dist/rich.js renderMarkdown must advance past parsed frontmatter instead of iterating raw source lines from index 0")
	}
}

func TestMarkdownFrontmatterCSSContract(t *testing.T) {
	kitCSS := readDistFile(t, "kit.css")

	if errs := lintWebFile("kit.css", kitCSS); len(errs) > 0 {
		t.Errorf("web/dist/kit.css lint violations: %v", errs)
	}
	if m := reHexColor.FindString(kitCSS); m != "" {
		t.Errorf("web/dist/kit.css contains forbidden raw hex color %q", m)
	}
	if reOnePxSolid.MatchString(kitCSS) {
		t.Errorf("web/dist/kit.css contains forbidden 1px solid border")
	}
	if strings.Contains(kitCSS, "calc(100vh") {
		t.Errorf("web/dist/kit.css contains forbidden calc(100vh layout expression")
	}

	desktopKit := desktopCSS(kitCSS)
	decls, ok := cssDeclsForSelector(desktopKit, ".dg-md-fm")
	if !ok {
		t.Fatalf("web/dist/kit.css missing desktop .dg-md-fm rule")
	}
	if !strings.Contains(decls, "var(--") {
		t.Errorf("web/dist/kit.css .dg-md-fm must use design tokens (var(--...)), got %q", decls)
	}
	if !strings.Contains(kitCSS, ".dg-md-fm dt") && !strings.Contains(kitCSS, ".dg-md-fm-") {
		t.Errorf("web/dist/kit.css must style frontmatter key/value rows (.dg-md-fm dt/dd or .dg-md-fm-*)")
	}
}