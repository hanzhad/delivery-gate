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