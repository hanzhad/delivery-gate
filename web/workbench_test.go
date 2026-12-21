package web_test

import (
	"regexp"
	"strings"
	"testing"
)

var (
	reExportUHasSplitWorkbench = regexp.MustCompile(`export\s+const\s+U\s*=\s*\{[^}]*\bsplitWorkbench\b`)
	reRowElsMultiCollection    = regexp.MustCompile(`\.(?:push|add)\(`)
	reRowElsIterate            = regexp.MustCompile(`(?:for\s*\(|\.forEach\()`)
	reSelectCurKeyGuard        = regexp.MustCompile(`(?:\bkey\s*===\s*curKey|\bcurKey\s*===\s*key)\b[^;\n]*return`)
	reSearchInputType          = regexp.MustCompile(`type\s*:\s*"search"`)
	reSearchPlaceholder        = regexp.MustCompile(`placeholder\s*:\s*"(?:Filter|Search)\.\.\."`)
	reSearchOnInput            = regexp.MustCompile(`\bonInput\s*:`)
	reSearchMatchFn            = regexp.MustCompile(`\.(?:includes|indexOf)\(`)
	reSideSearchFlexShrinkZero = regexp.MustCompile(`flex-shrink\s*:\s*0\b`)
	reSideSearchHexColor       = regexp.MustCompile(`#[0-9a-fA-F]{3,8}\b`)
	reSideSearchOnePxSolid     = regexp.MustCompile(`1px\s+solid`)
	reSideSearchInlineStyle    = regexp.MustCompile(`\bstyle\s*:|\.style\.`)
)

func extractSplitWorkbenchBlock(t *testing.T, appJS string) string {
	t.Helper()
	start := strings.Index(appJS, "function splitWorkbench(")
	if start < 0 {
		t.Fatalf("web/dist/app.js missing function splitWorkbench(")
	}
	block := appJS[start:]
	if end := strings.Index(block, "\nexport const U"); end > 0 {
		block = block[:end]
	}
	return block
}

func TestSplitWorkbenchExportAndStructure(t *testing.T) {
	appJS := readDistFile(t, "app.js")
	if !reExportUHasSplitWorkbench.MatchString(appJS) {
		t.Errorf("web/dist/app.js must export splitWorkbench on U")
	}

	wb := extractSplitWorkbenchBlock(t, appJS)
	for _, want := range []string{
		"dg-split",
		"dg-side-col",
		"dg-side-pin",
		"dg-side-list",
		"dg-split-main",
		"dg-grp-h",
		"itemRow(",
		"pinnedRow",
		"groups",
		"rightPane",
		"setRight",
	} {
		if !strings.Contains(wb, want) {
			t.Errorf("web/dist/app.js splitWorkbench missing required token %q", want)
		}
	}

	appCSS := desktopCSS(readDistFile(t, "app.css"))
	for _, sel := range []string{".dg-split", ".dg-side-col", ".dg-side-pin", ".dg-side-list", ".dg-split-main"} {
		if _, ok := cssRule(appCSS, sel); !ok {
			t.Errorf("web/dist/app.css missing desktop %s rule for SplitWorkbench", sel)
		}
	}
}

func TestSplitWorkbenchDuplicateKeysAndInPlaceSelection(t *testing.T) {
	appJS := readDistFile(t, "app.js")
	wb := extractSplitWorkbenchBlock(t, appJS)

	if !strings.Contains(wb, "rowEls") {
		t.Errorf("web/dist/app.js splitWorkbench must track row elements in rowEls")
	}
	if !reRowElsMultiCollection.MatchString(wb) || !reRowElsIterate.MatchString(wb) {
		t.Errorf("web/dist/app.js splitWorkbench must store all row elements per key (array/Set) and iterate them to prevent stale aria-current on duplicate keys")
	}
	if !strings.Contains(wb, "aria-current") {
		t.Errorf("web/dist/app.js splitWorkbench must toggle aria-current in place")
	}
	if !strings.Contains(wb, "history.replaceState") {
		t.Errorf("web/dist/app.js splitWorkbench must support history.replaceState on in-place selection")
	}

	selIdx := strings.Index(wb, "const select")
	if selIdx < 0 {
		selIdx = strings.Index(wb, "function select(")
	}
	if selIdx < 0 {
		t.Fatalf("web/dist/app.js splitWorkbench missing select(key) handler")
	}
	selBlock := wb[selIdx:]
	onSelectIdx := strings.Index(selBlock, "onSelect")
	if onSelectIdx < 0 {
		t.Fatalf("web/dist/app.js splitWorkbench select() must invoke onSelect")
	}
	beforeOnSelect := selBlock[:onSelectIdx]
	if !reSelectCurKeyGuard.MatchString(beforeOnSelect) {
		t.Errorf("web/dist/app.js splitWorkbench select(key) must early-return when key === curKey before calling onSelect")
	}
	if strings.Contains(beforeOnSelect, "dg-side-list") {
		t.Errorf("web/dist/app.js splitWorkbench select(key) must preserve .dg-side-list scroll position instead of rebuilding it")
	}
}

func TestSplitWorkbenchSidebarSearch(t *testing.T) {
	appJS := readDistFile(t, "app.js")
	wb := extractSplitWorkbenchBlock(t, appJS)

	if !strings.Contains(wb, "dg-side-search") {
		t.Errorf("web/dist/app.js splitWorkbench must render a pinned .dg-side-search search container")
	}
	if !strings.Contains(wb, `el("input"`) || !reSearchInputType.MatchString(wb) {
		t.Errorf("web/dist/app.js splitWorkbench must render an <input type=\"search\"> inside .dg-side-search")
	}
	if !reSearchPlaceholder.MatchString(wb) {
		t.Errorf("web/dist/app.js splitWorkbench search input must set placeholder to \"Filter...\" or \"Search...\"")
	}
	if !reSearchOnInput.MatchString(wb) {
		t.Errorf("web/dist/app.js splitWorkbench search input must wire an onInput handler for live filtering")
	}
	if strings.Contains(wb, "innerHTML") || reSideSearchInlineStyle.MatchString(wb) {
		t.Errorf("web/dist/app.js splitWorkbench must not use innerHTML or inline style")
	}
	if strings.Contains(wb, "set(leftCol") {
		t.Errorf("web/dist/app.js splitWorkbench must filter rows in place without remounting the search input")
	}

	if listIdx := strings.Index(wb, `div("dg-side-list"`); listIdx >= 0 {
		listCall := wb[listIdx:]
		if nl := strings.Index(listCall, "\n"); nl >= 0 {
			listCall = listCall[:nl]
		}
		if strings.Contains(listCall, "dg-side-search") {
			t.Errorf("web/dist/app.js splitWorkbench must place .dg-side-search outside .dg-side-list so it never scrolls away")
		}
	}

	if !strings.Contains(wb, "toLowerCase()") || !reSearchMatchFn.MatchString(wb) {
		t.Errorf("web/dist/app.js splitWorkbench search must filter case-insensitively using toLowerCase() and includes/indexOf")
	}
	for _, field := range []string{"title", "subtitle", "badges"} {
		if !strings.Contains(wb, field) {
			t.Errorf("web/dist/app.js splitWorkbench search must match against item %s", field)
		}
	}
	if !strings.Contains(wb, ".hidden") && strings.Count(wb, ".filter(") < 2 {
		t.Errorf("web/dist/app.js splitWorkbench search must hide empty group headers during filtering")
	}
	if !strings.Contains(wb, "No matching items") {
		t.Errorf("web/dist/app.js splitWorkbench search must show \"No matching items\" empty state when zero items match")
	}

	appCSS := readDistFile(t, "app.css")
	rule, ok := cssRule(desktopCSS(appCSS), ".dg-side-search")
	if !ok {
		t.Errorf("web/dist/app.css missing desktop .dg-side-search rule")
	} else if !reSideSearchFlexShrinkZero.MatchString(rule) {
		t.Errorf("web/dist/app.css .dg-side-search rule must set flex-shrink: 0; got: %s", rule)
	}
	if reSideSearchHexColor.MatchString(appCSS) {
		t.Errorf("web/dist/app.css must not contain raw #hex colors")
	}
	if reSideSearchOnePxSolid.MatchString(appCSS) {
		t.Errorf("web/dist/app.css must not contain 1px solid borders")
	}
	if strings.Contains(appCSS, "calc(100vh") {
		t.Errorf("web/dist/app.css must not contain calc(100vh...) offsets")
	}
}
