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
		"entity-inspector.js",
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
	for _, want := range []string{"projName", "dg-split", "dg-side-list"} {
		if !strings.Contains(app, want) {
			t.Errorf("web/dist/app.js missing %q", want)
		}
	}
	proj := readDistFile(t, "screens/projects.js")
	for _, want := range []string{"agents_md", "skill_md", "U.projName", "U.splitWorkbench"} {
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

	if wbIdx := strings.Index(app, "function splitWorkbench("); wbIdx < 0 {
		t.Errorf("web/dist/app.js missing splitWorkbench helper")
	} else {
		wbBlock := app[wbIdx:]
		if end := strings.Index(wbBlock, "\nexport const U"); end > 0 {
			wbBlock = wbBlock[:end]
		}
		for _, want := range []string{"dg-side-list", "dg-side-pin", "itemRow("} {
			if !strings.Contains(wbBlock, want) {
				t.Errorf("web/dist/app.js splitWorkbench missing %q", want)
			}
		}
	}

	for _, rel := range []string{"screens/projects.js", "screens/global.js"} {
		src := readDistFile(t, rel)
		if strings.Contains(src, "dg-side-item") {
			t.Errorf("web/dist/%s must not use flat dg-side-item rows", rel)
		}
		if !strings.Contains(src, "U.splitWorkbench(") {
			t.Errorf("web/dist/%s must use U.splitWorkbench(", rel)
		}
	}

	screens := []struct {
		rel        string
		marker     string
		endMarker  string
		cardPrefix string
	}{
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
	} else {
		if !strings.Contains(splitMainRule, "overflow:hidden") {
			t.Errorf("web/dist/app.css .dg-split-main must set overflow:hidden, got %q", splitMainRule)
		}
		if strings.Contains(splitMainRule, "overflow-y:auto") {
			t.Errorf("web/dist/app.css .dg-split-main must not set overflow-y:auto, got %q", splitMainRule)
		}
	}

	for _, sel := range []string{".dg-split-main>.dg-card:last-child", ".dg-split-main>.dg-stack:last-child"} {
		rule, ok := cssRule(desktopApp, sel)
		if !ok {
			t.Errorf("web/dist/app.css missing %s rule", sel)
			continue
		}
		for _, want := range []string{"flex:1", "min-height:0", "overflow-y:auto"} {
			if !strings.Contains(rule, want) {
				t.Errorf("web/dist/app.css %s must set %q, got %q", sel, want, rule)
			}
		}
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

var (
	reDefaultHashGlobal    = regexp.MustCompile(`location\.hash\s*\|\|\s*"#/global"`)
	reDefaultSectionGlobal = regexp.MustCompile(`parts\[0\]\s*\|\|\s*"global"`)
	reFallbackActiveGlobal = regexp.MustCompile(`views\[route\.section\]\s*\?\s*route\.section\s*:\s*"global"`)
	reReqIdAdvance         = regexp.MustCompile(`(\+\+reqId|reqId\+\+|reqId\s*\+=\s*1)`)
	reSystemHealthCard     = regexp.MustCompile(`U\.crd\(\s*"System Health"\s*,`)
)

func TestGlobalIsDefaultLandingScreen(t *testing.T) {
	app := readDistFile(t, "app.js")

	navStart := strings.Index(app, "const NAV")
	if navStart < 0 {
		t.Fatalf("web/dist/app.js missing NAV declaration")
	}
	navLineEnd := strings.IndexByte(app[navStart:], '\n')
	navLine := app[navStart:]
	if navLineEnd > 0 {
		navLine = navLine[:navLineEnd]
	}
	globalIdx := strings.Index(navLine, `"global"`)
	projectsIdx := strings.Index(navLine, `"projects"`)
	if globalIdx < 0 || projectsIdx < 0 {
		t.Fatalf("web/dist/app.js NAV must contain both global and projects: %s", navLine)
	}
	if globalIdx >= projectsIdx {
		t.Errorf("web/dist/app.js NAV must place global before projects: %s", navLine)
	}

	mountStart := strings.Index(app, "function mount(")
	if mountStart < 0 {
		t.Fatalf("web/dist/app.js missing mount() function")
	}
	mountBlock := app[mountStart:]
	if !reDefaultHashGlobal.MatchString(mountBlock) {
		t.Errorf(`web/dist/app.js mount() must default empty location.hash to "#/global"`)
	}
	if !reDefaultSectionGlobal.MatchString(mountBlock) {
		t.Errorf(`web/dist/app.js mount() must default route.section to "global"`)
	}
	if !reFallbackActiveGlobal.MatchString(mountBlock) {
		t.Errorf(`web/dist/app.js mount() must fall back unknown sections to "global"`)
	}
}

func TestSplitViewInstantItemSwitching(t *testing.T) {
	proj := readDistFile(t, "screens/projects.js")
	projStart := strings.Index(proj, "function detail(")
	if projStart < 0 {
		t.Fatalf("web/dist/screens/projects.js missing detail()")
	}
	projDetail := proj[projStart:]
	if !strings.Contains(projDetail, "history.replaceState") {
		t.Errorf("web/dist/screens/projects.js detail() must use history.replaceState for in-place item switching")
	}
	if strings.Contains(projDetail, "ctx.navigate(`#/projects/${e}/item/") {
		t.Errorf("web/dist/screens/projects.js detail() must switch items in-place without forcing full hashchange navigation")
	}

	store := readDistFile(t, "screens/store.js")
	storeStart := strings.Index(store, "function detail(")
	if storeStart < 0 {
		t.Fatalf("web/dist/screens/store.js missing detail()")
	}
	storeDetail := store[storeStart:]
	if !strings.Contains(storeDetail, "history.replaceState") {
		t.Errorf("web/dist/screens/store.js detail() must use history.replaceState for in-place item switching")
	}
	if strings.Contains(storeDetail, "ctx.navigate(`#/store/${U.enc(x)}/") {
		t.Errorf("web/dist/screens/store.js detail() must switch items in-place without forcing full hashchange navigation")
	}
	if !strings.Contains(storeDetail, "reqId") || !reReqIdAdvance.MatchString(storeDetail) {
		t.Errorf("web/dist/screens/store.js detail() must guard async README fetches with a monotonic reqId counter")
	}

	gl := readDistFile(t, "screens/global.js")
	if !strings.Contains(gl, "history.replaceState") {
		t.Errorf("web/dist/screens/global.js must use history.replaceState for in-place item switching")
	}

	ei := readDistFile(t, "entity-inspector.js")
	if !strings.Contains(ei, "reqId") || !reReqIdAdvance.MatchString(ei) {
		t.Errorf("web/dist/entity-inspector.js must guard async doc fetches with a monotonic reqId counter")
	}
}

func TestGlobalAppRowsAndToolbarHealth(t *testing.T) {
	gl := readDistFile(t, "screens/global.js")
	for _, want := range []string{
		"Global Guards",
		"Global Skills",
		"Global Rules",
		"Global configuration",
		"U.splitWorkbench(",
		"U.configEditor",
		"openModal",
		"System Health",
	} {
		if !strings.Contains(gl, want) {
			t.Errorf("web/dist/screens/global.js missing %q", want)
		}
	}
	if reSystemHealthCard.MatchString(gl) {
		t.Errorf(`web/dist/screens/global.js must move System Health into a header modal instead of rendering U.crd("System Health", ...)`)
	}
}

func TestProjectGroupedSplitViewAndFilesTab(t *testing.T) {
	proj := readDistFile(t, "screens/projects.js")
	if strings.Contains(proj, `"All active"`) {
		t.Errorf(`web/dist/screens/projects.js must remove the "All active" scope tab`)
	}
	if strings.Contains(proj, `{enabled:true}`) {
		t.Errorf("web/dist/screens/projects.js must render real item.config instead of {enabled:true} fallback stub")
	}
	for _, want := range []string{
		`"Presets"`,
		`"Adapters"`,
		`"Apps"`,
		`"Skills"`,
		`"Enabled"`,
		`"Disabled"`,
		`"Overridden"`,
		"U.configEditor",
		"item.config",
		"U.splitWorkbench",
		"EntityInspector",
		"Project configuration",
	} {
		if !strings.Contains(proj, want) {
			t.Errorf("web/dist/screens/projects.js missing %q", want)
		}
	}

	gl := readDistFile(t, "screens/global.js")
	for _, want := range []string{
		"U.splitWorkbench",
		"EntityInspector",
		"Global configuration",
	} {
		if !strings.Contains(gl, want) {
			t.Errorf("web/dist/screens/global.js missing %q", want)
		}
	}

	ei := readDistFile(t, "entity-inspector.js")
	for _, want := range []string{
		`"Files"`,
		"U.appFilesView",
		`"Open on GitHub"`,
		"FileViewer",
		"dg-ei",
	} {
		if !strings.Contains(ei, want) {
			t.Errorf("web/dist/entity-inspector.js missing %q", want)
		}
	}

	app := readDistFile(t, "app.js")
	for _, want := range []string{
		"configEditor",
		"appFilesView",
		"splitWorkbench",
		"/api/v1/apps/",
		"/files",
	} {
		if !strings.Contains(app, want) {
			t.Errorf("web/dist/app.js missing %q", want)
		}
	}
}

func TestTwoStepInstallDependencyUninstallAndInstalledOnPC(t *testing.T) {
	app := readDistFile(t, "app.js")
	for _, want := range []string{
		"addToProjectModal",
		"uninstallAppModal",
		"/apps/add",
		"/usage",
	} {
		if !strings.Contains(app, want) {
			t.Errorf("web/dist/app.js missing %q", want)
		}
	}

	store := readDistFile(t, "screens/store.js")
	for _, want := range []string{
		"installed_apps",
		"U.uninstallAppModal",
		"U.addToProjectModal",
		`"Uninstall"`,
		`"Add to project"`,
		`"Installed"`,
	} {
		if !strings.Contains(store, want) {
			t.Errorf("web/dist/screens/store.js missing %q", want)
		}
	}

	gl := readDistFile(t, "screens/global.js")
	for _, want := range []string{
		`"Installed on this PC"`,
		"installed_apps",
		"U.addToProjectModal",
		"U.uninstallAppModal",
	} {
		if !strings.Contains(gl, want) {
			t.Errorf("web/dist/screens/global.js missing %q", want)
		}
	}
}

func TestPinnedDetailHeaderAndNonCollapsingTabs(t *testing.T) {
	desktopKit := desktopCSS(readDistFile(t, "kit.css"))
	tabsRule, ok := cssRule(desktopKit, ".dg-tabs")
	if !ok {
		t.Errorf("web/dist/kit.css missing .dg-tabs rule")
	} else if !strings.Contains(tabsRule, "flex-shrink:0") {
		t.Errorf("web/dist/kit.css .dg-tabs must set flex-shrink:0, got %q", tabsRule)
	}

	desktopApp := desktopCSS(readDistFile(t, "app.css"))
	splitChildRule, ok := cssRule(desktopApp, ".dg-split-main>*")
	if !ok {
		t.Errorf("web/dist/app.css missing .dg-split-main>* rule")
	} else if !strings.Contains(splitChildRule, "flex-shrink:0") {
		t.Errorf("web/dist/app.css .dg-split-main>* must set flex-shrink:0, got %q", splitChildRule)
	}
}

func responsiveCSS(css string) string {
	if idx := strings.Index(css, "@media"); idx >= 0 {
		return css[idx:]
	}
	return ""
}

func compactCSS(rule string) string {
	return strings.ReplaceAll(strings.ReplaceAll(rule, " ", ""), "\t", "")
}

func TestFileViewerInnerScrollAndMiniIDEContract(t *testing.T) {
	kitCSS := readDistFile(t, "kit.css")
	desktopKit := desktopCSS(kitCSS)
	kitChecks := []struct {
		sel   string
		wants []string
	}{
		{sel: ".dg-fv", wants: []string{"flex:1", "min-height:0", "overflow:hidden"}},
		{sel: ".dg-fv-bar", wants: []string{"flex-shrink:0"}},
		{sel: ".dg-fv-body", wants: []string{"flex:1", "min-height:0", "overflow:auto"}},
	}
	for _, tc := range kitChecks {
		rule, ok := cssRule(desktopKit, tc.sel)
		if !ok {
			t.Errorf("web/dist/kit.css missing desktop %s rule", tc.sel)
			continue
		}
		norm := compactCSS(rule)
		for _, want := range tc.wants {
			if !strings.Contains(norm, want) {
				t.Errorf("web/dist/kit.css %s must set %q, got %q", tc.sel, want, rule)
			}
		}
	}
	respKit := compactCSS(responsiveCSS(kitCSS))
	for _, want := range []string{".dg-fv", ".dg-fv-body", "overflow:visible"} {
		if !strings.Contains(respKit, want) {
			t.Errorf("web/dist/kit.css responsive @media rules missing %q", want)
		}
	}

	appCSS := readDistFile(t, "app.css")
	desktopApp := desktopCSS(appCSS)
	appChecks := []struct {
		sel   string
		wants []string
	}{
		{sel: ".dg-split-main>.dg-fv", wants: []string{"flex:1", "min-height:0", "overflow:hidden"}},
		{sel: ".dg-side-pin", wants: []string{"flex-shrink:0"}},
		{sel: ".dg-side-col .dg-ib-main", wants: []string{"flex-direction:column"}},
		{sel: ".dg-side-col .dg-ib-badges", wants: []string{"flex-wrap:wrap"}},
		{sel: ".dg-ide", wants: []string{"minmax(190px,240px)", "min-height:0", "overflow:hidden"}},
		{sel: ".dg-ide-tree", wants: []string{"min-height:0", "overflow-y:auto"}},
		{sel: ".dg-ide-pane", wants: []string{"min-height:0", "overflow:hidden"}},
		{sel: ".dg-cfg-body", wants: []string{"flex:1", "min-height:0", "overflow:hidden"}},
		{sel: ".dg-cfg-scroll", wants: []string{"flex:1", "min-height:0", "overflow-y:auto"}},
	}
	for _, tc := range appChecks {
		rule, ok := cssRule(desktopApp, tc.sel)
		if !ok {
			t.Errorf("web/dist/app.css missing desktop %s rule", tc.sel)
			continue
		}
		norm := compactCSS(rule)
		for _, want := range tc.wants {
			if !strings.Contains(norm, want) {
				t.Errorf("web/dist/app.css %s must set %q, got %q", tc.sel, want, rule)
			}
		}
	}
	respApp := compactCSS(responsiveCSS(appCSS))
	for _, want := range []string{".dg-ide", ".dg-ide-tree", ".dg-ide-pane", ".dg-cfg"} {
		if !strings.Contains(respApp, want) {
			t.Errorf("web/dist/app.css responsive @media rules missing %q", want)
		}
	}

	appJS := readDistFile(t, "app.js")
	if idx := strings.Index(appJS, "const itemRow"); idx < 0 {
		t.Fatalf("web/dist/app.js missing itemRow")
	} else {
		block := appJS[idx:]
		if end := strings.Index(block, "\nfunction "); end > 0 {
			block = block[:end]
		}
		for _, want := range []string{"dg-ib-main", "dg-ib-badges"} {
			if !strings.Contains(block, want) {
				t.Errorf("web/dist/app.js itemRow missing %q for 3-line narrow card layout", want)
			}
		}
	}

	if idx := strings.Index(appJS, "function configEditor("); idx < 0 {
		t.Fatalf("web/dist/app.js missing configEditor")
	} else {
		block := appJS[idx:]
		if end := strings.Index(block, "\nfunction configPage("); end > 0 {
			block = block[:end]
		}
		for _, want := range []string{"dg-cfg", "dg-cfg-body", "dg-cfg-scroll", "FileViewer"} {
			if !strings.Contains(block, want) {
				t.Errorf("web/dist/app.js configEditor missing %q", want)
			}
		}
	}

	if idx := strings.Index(appJS, "function appFilesView("); idx < 0 {
		t.Fatalf("web/dist/app.js missing appFilesView")
	} else {
		block := appJS[idx:]
		if end := strings.Index(block, "\nfunction addToProjectModal("); end > 0 {
			block = block[:end]
		}
		for _, want := range []string{"dg-ide", "dg-ide-tree", "dg-ide-pane", "dg-tree-node", "folder-open", "aria-expanded", "FileViewer"} {
			if !strings.Contains(block, want) {
				t.Errorf("web/dist/app.js appFilesView missing %q", want)
			}
		}
		if !strings.Contains(block, "reqId") || !reReqIdAdvance.MatchString(block) {
			t.Errorf("web/dist/app.js appFilesView must guard file fetches with a monotonic reqId counter")
		}
	}
}

func TestEntityInspectorTabSwitchInvalidatesInFlightDocFetch(t *testing.T) {
	ei := readDistFile(t, "entity-inspector.js")
	start := strings.Index(ei, "const drawBody = () => {")
	if start < 0 {
		t.Fatalf("web/dist/entity-inspector.js missing drawBody helper")
	}
	block := ei[start:]
	if end := strings.Index(block, "\n  drawHeader();"); end > 0 {
		block = block[:end]
	}
	advLoc := reReqIdAdvance.FindStringIndex(block)
	if advLoc == nil {
		t.Fatalf("web/dist/entity-inspector.js drawBody must advance reqId on every tab change")
	}
	renderIdx := strings.Index(block, "renderDoc(")
	if renderIdx < 0 {
		t.Fatalf("web/dist/entity-inspector.js drawBody missing renderDoc dispatch")
	}
	if advLoc[0] > renderIdx {
		t.Errorf("web/dist/entity-inspector.js drawBody must advance reqId before dispatching to renderDoc/tabs")
	}
}

