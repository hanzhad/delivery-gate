package web_test

import (
	"regexp"
	"strings"
	"testing"
)

var reNullInReplaceChildren = regexp.MustCompile(`\.replaceChildren\([^;]*:\s*null\b`)

func TestNoRawNullInReplaceChildren(t *testing.T) {
	files := []string{
		"app.js",
		"screens/projects.js",
		"screens/global.js",
		"screens/store.js",
		"screens/updates.js",
	}
	for _, rel := range files {
		src := readDistFile(t, rel)
		if m := reNullInReplaceChildren.FindString(src); m != "" {
			t.Errorf("web/dist/%s passes nullable ternary directly to replaceChildren (renders literal 'null'): %s", rel, m)
		}
	}
}

func TestBackButtonUsesChevronLeft(t *testing.T) {
	icons := readDistFile(t, "icons.js")
	if !strings.Contains(icons, `"chevron-left"`) {
		t.Errorf("web/dist/icons.js missing chevron-left icon")
	}
	app := readDistFile(t, "app.js")
	if strings.Contains(app, `btn("Back",()=>navTo(back),"chevron-right"`) {
		t.Errorf("web/dist/app.js Back button still uses chevron-right instead of chevron-left")
	}
	if !strings.Contains(app, `"chevron-left"`) {
		t.Errorf("web/dist/app.js Back button must use chevron-left")
	}
}

func TestHumanProjectNamingAndDetailMarkdown(t *testing.T) {
	app := readDistFile(t, "app.js")
	if !strings.Contains(app, "projName") {
		t.Errorf("web/dist/app.js must export projName helper for human-friendly project names")
	}
	proj := readDistFile(t, "screens/projects.js")
	for _, want := range []string{"agents_md", "skill_md", "U.projName", "dg-split", "dg-side-list"} {
		if !strings.Contains(proj, want) {
			t.Errorf("web/dist/screens/projects.js missing %q", want)
		}
	}
	if strings.Contains(proj, `dg-${name}.md active.`) {
		t.Errorf("web/dist/screens/projects.js still uses stub text instead of rendering agents_md")
	}
}

func TestStickyHeaderInnerScrollSplitPaneAndResponsive(t *testing.T) {
	kit := readDistFile(t, "kit.css")
	if !strings.Contains(kit, "position:sticky") || !strings.Contains(kit, ".dg-header") {
		t.Errorf("web/dist/kit.css must pin .dg-header with position:sticky")
	}
	appCSS := readDistFile(t, "app.css")
	for _, want := range []string{".dg-scroll-list", "overflow-y:auto", ".dg-split", ".dg-side-list", "text-overflow:ellipsis", "flex-wrap:nowrap", "min-width:0"} {
		if !strings.Contains(appCSS, want) {
			t.Errorf("web/dist/app.css missing layout/responsive rule %q", want)
		}
	}
}

func TestScrollListsFillViewportAndHeaderAligns(t *testing.T) {
	appCSS := readDistFile(t, "app.css")
	if strings.Contains(appCSS, "540px") {
		t.Errorf("web/dist/app.css must not cap .dg-scroll-list at fixed 540px")
	}
	if strings.Contains(appCSS, "calc(100vh") {
		t.Errorf("web/dist/app.css must not use magic calc(100vh pixel offsets")
	}
	for _, want := range []string{".dg-scroll-list--full", "flex:1", "min-height:0", ".dg-header>.dg-rb"} {
		if !strings.Contains(appCSS, want) {
			t.Errorf("web/dist/app.css missing viewport-height/header-alignment rule %q", want)
		}
	}
	proj := readDistFile(t, "screens/projects.js")
	if !strings.Contains(proj, "dg-scroll-list--full") {
		t.Errorf("web/dist/screens/projects.js must use dg-scroll-list--full for Projects list")
	}
	store := readDistFile(t, "screens/store.js")
	if !strings.Contains(store, "dg-scroll-list--full") {
		t.Errorf("web/dist/screens/store.js must use dg-scroll-list--full for Store catalog")
	}
}

func cssRule(css, selector string) (string, bool) {
	re := regexp.MustCompile(regexp.QuoteMeta(selector) + `(?:\s*,\s*[^\{]+)?\s*\{([^}]*)\}`)
	m := re.FindStringSubmatch(css)
	if len(m) < 2 {
		return "", false
	}
	return m[1], true
}

func desktopCSS(css string) string {
	if idx := strings.Index(css, "@media"); idx >= 0 {
		return css[:idx]
	}
	return css
}

var (
	reItemRowAriaCurrent = regexp.MustCompile(`"aria-current"\s*:\s*active\s*\?\s*"true"\s*:\s*null`)
	reSplitMinMax        = regexp.MustCompile(`minmax\(280px,\s*340px\)`)
	reExactHeight100vh   = regexp.MustCompile(`(?:^|[;\s])height:100vh`)
)

func TestLeftRailNarrowsRealCardsWithItemRows(t *testing.T) {
	app := readDistFile(t, "app.js")
	idx := strings.Index(app, "const itemRow")
	if idx < 0 {
		t.Fatalf("web/dist/app.js missing itemRow helper")
	}
	end := strings.Index(app[idx:], "\nfunction ")
	itemRowBlock := app[idx:]
	if end > 0 {
		itemRowBlock = itemRowBlock[:end]
	}
	if !reItemRowAriaCurrent.MatchString(itemRowBlock) {
		t.Errorf(`web/dist/app.js itemRow must set "aria-current":active?"true":null`)
	}

	appCSS := readDistFile(t, "app.css")
	for _, want := range []string{`.dg-ib[aria-current="true"]`, `.dg-side-col .dg-ib`} {
		if !strings.Contains(appCSS, want) {
			t.Errorf("web/dist/app.css missing %q rule", want)
		}
	}
	splitRule, ok := cssRule(appCSS, ".dg-split")
	if !ok {
		t.Errorf("web/dist/app.css missing .dg-split rule")
	} else if !reSplitMinMax.MatchString(splitRule) {
		t.Errorf("web/dist/app.css .dg-split must use minmax(280px,340px), got %q", splitRule)
	}

	screens := []struct {
		rel        string
		marker     string
		endMarker  string
		cardPrefix string
	}{
		{rel: "screens/projects.js", marker: "function detail(", cardPrefix: `U.crd("Installed"`},
		{rel: "screens/updates.js", marker: "if(sel){", endMarker: "}else if(", cardPrefix: `U.crd(tabTitle`},
		{rel: "screens/store.js", marker: "function detail(", cardPrefix: `U.crd(src`},
	}
	for _, sc := range screens {
		src := readDistFile(t, sc.rel)
		if strings.Contains(src, "dg-side-item") {
			t.Errorf("web/dist/%s must not use flat dg-side-item rows", sc.rel)
		}
		start := strings.Index(src, sc.marker)
		if start < 0 {
			t.Errorf("web/dist/%s missing %q block", sc.rel, sc.marker)
			continue
		}
		block := src[start:]
		if sc.endMarker != "" {
			if stop := strings.Index(block, sc.endMarker); stop > 0 {
				block = block[:stop]
			}
		}
		for _, want := range []string{sc.cardPrefix, "U.itemRow(", "dg-side-list"} {
			if !strings.Contains(block, want) {
				t.Errorf("web/dist/%s %s missing %q", sc.rel, sc.marker, want)
			}
		}
	}
}

func TestSingleScrollbarOnFullLists(t *testing.T) {
	desktopKit := desktopCSS(readDistFile(t, "kit.css"))
	for _, sel := range []string{".dg-shell", ".dg-workspace"} {
		rule, ok := cssRule(desktopKit, sel)
		if !ok {
			t.Errorf("web/dist/kit.css missing desktop %s rule", sel)
			continue
		}
		if !reExactHeight100vh.MatchString(rule) {
			t.Errorf("web/dist/kit.css desktop %s must set height:100vh (not min-height), got %q", sel, rule)
		}
		if !strings.Contains(rule, "overflow:hidden") {
			t.Errorf("web/dist/kit.css desktop %s must set %q, got %q", sel, "overflow:hidden", rule)
		}
	}

	mainRule, ok := cssRule(desktopKit, ".dg-main")
	if !ok {
		t.Errorf("web/dist/kit.css missing desktop .dg-main rule")
	} else {
		for _, want := range []string{"min-height:0", "overflow-y:auto"} {
			if !strings.Contains(mainRule, want) {
				t.Errorf("web/dist/kit.css desktop .dg-main must set %q, got %q", want, mainRule)
			}
		}
	}

	desktopApp := desktopCSS(readDistFile(t, "app.css"))
	for _, sel := range []string{".dg-main:has(.dg-scroll-list)", ".dg-main:has(.dg-split)"} {
		rule, ok := cssRule(desktopApp, sel)
		if !ok {
			t.Errorf("web/dist/app.css missing %s rule", sel)
		} else if !strings.Contains(rule, "overflow:hidden") {
			t.Errorf("web/dist/app.css %s must set overflow:hidden, got %q", sel, rule)
		}
	}

	cardScrollRule, ok := cssRule(desktopApp, ".dg-card:has(.dg-scroll-list)")
	if !ok {
		t.Errorf("web/dist/app.css missing .dg-card:has(.dg-scroll-list) rule")
	} else {
		for _, want := range []string{"flex:1", "min-height:0"} {
			if !strings.Contains(cardScrollRule, want) {
				t.Errorf("web/dist/app.css .dg-card:has(.dg-scroll-list) must set %q, got %q", want, cardScrollRule)
			}
		}
	}

	splitRule, ok := cssRule(desktopApp, ".dg-split")
	if !ok {
		t.Errorf("web/dist/app.css missing .dg-split rule")
	} else {
		for _, want := range []string{"flex:1", "min-height:0", "align-items:stretch"} {
			if !strings.Contains(splitRule, want) {
				t.Errorf("web/dist/app.css .dg-split must set %q, got %q", want, splitRule)
			}
		}
	}

	splitMainRule, ok := cssRule(desktopApp, ".dg-split-main")
	if !ok {
		t.Errorf("web/dist/app.css missing .dg-split-main rule")
	} else if !strings.Contains(splitMainRule, "overflow-y:auto") {
		t.Errorf("web/dist/app.css .dg-split-main must set overflow-y:auto, got %q", splitMainRule)
	}

	scrollRule, hasScroll := cssRule(desktopApp, ".dg-scroll-list")
	fullRule, hasFull := cssRule(desktopApp, ".dg-scroll-list--full")
	combinedScroll := scrollRule + ";" + fullRule
	if !hasScroll && !hasFull {
		t.Errorf("web/dist/app.css missing .dg-scroll-list / .dg-scroll-list--full rule")
	} else {
		for _, want := range []string{"flex:1", "min-height:0"} {
			if !strings.Contains(combinedScroll, want) {
				t.Errorf("web/dist/app.css .dg-scroll-list / .dg-scroll-list--full must set %q", want)
			}
		}
	}
}
