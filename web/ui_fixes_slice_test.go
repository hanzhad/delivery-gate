package web_test

import (
	"regexp"
	"strings"
	"testing"
)

var (
	reUIFixesSearchInputType  = regexp.MustCompile(`type\s*:\s*["']search["']`)
	reUIFixesCSSHeightDecl    = regexp.MustCompile(`(?:^|;)\s*height\s*:`)
	reUIFixesCSSMinHeightDecl = regexp.MustCompile(`(?:^|;)\s*min-height\s*:`)
	reUIFixesPresetObjFields  = regexp.MustCompile(`\.app\b[\s\S]{0,120}\.name\b|\.name\b[\s\S]{0,120}\.app\b`)
	reUIFixesUninstallConfigs = regexp.MustCompile(`(?i)(?:also\s+remov\w*|remov\w*\s+from)[\s\S]{0,80}global[\s\S]{0,80}project`)
	reUIFixesNoMatchEmptyMsg  = regexp.MustCompile(`(?i)no (?:matching )?apps|no matches|nothing matched`)
	reUIFixesFootConditional  = regexp.MustCompile(`\?\s*el\(\s*["']div["']\s*,\s*\{\s*className\s*:\s*["']dg-catalog-card-foot["']`)
)

func sliceBetween(t *testing.T, file, src, start, end string) string {
	t.Helper()
	i := strings.Index(src, start)
	if i < 0 {
		t.Fatalf("%s missing start marker %q", file, start)
	}
	rest := src[i:]
	if end == "" {
		return rest
	}
	j := strings.Index(rest, end)
	if j < 0 {
		t.Fatalf("%s missing end marker %q after %q", file, end, start)
	}
	return rest[:j]
}

func TestCatalogCardReplacesDetailsWithOpenIcon(t *testing.T) {
	catSrc := readDistFile(t, "catalog-view.js")
	if errs := lintWebFile("catalog-view.js", catSrc); len(errs) > 0 {
		t.Fatalf("web/dist/catalog-view.js lint violations: %v", errs)
	}
	if strings.Contains(catSrc, `"Details"`) || strings.Contains(catSrc, `'Details'`) {
		t.Errorf("web/dist/catalog-view.js must not render a Details button")
	}
	for _, want := range []string{
		"dg-catalog-card-open",
		`Icon("external-link"`,
	} {
		if !strings.Contains(catSrc, want) {
			t.Errorf("web/dist/catalog-view.js missing %q", want)
		}
	}
	if !reUIFixesFootConditional.MatchString(catSrc) {
		t.Errorf("web/dist/catalog-view.js must conditionally render dg-catalog-card-foot only when an action node exists")
	}

	appCSS := readDistFile(t, "app.css")
	if errs := lintWebFile("app.css", appCSS); len(errs) > 0 {
		t.Fatalf("web/dist/app.css lint violations: %v", errs)
	}
	desktop := desktopCSS(appCSS)
	if _, ok := cssRule(desktop, ".dg-catalog-card-open"); !ok {
		t.Errorf("web/dist/app.css missing .dg-catalog-card-open rule")
	}
	if _, ok := cssRule(desktop, ".dg-catalog-card--clickable:hover .dg-catalog-card-open"); !ok {
		t.Errorf("web/dist/app.css missing .dg-catalog-card--clickable:hover .dg-catalog-card-open rule")
	}
}

func TestStoreAndInstalledModalsExposeAddToProject(t *testing.T) {
	storeSrc := readDistFile(t, "screens/store.js")
	if errs := lintWebFile("screens/store.js", storeSrc); len(errs) > 0 {
		t.Fatalf("web/dist/screens/store.js lint violations: %v", errs)
	}
	catalogBody := sliceBetween(t, "web/dist/screens/store.js", storeSrc, "function catalog(", "function detail(")
	storeModalBody := sliceBetween(t, "web/dist/screens/store.js", catalogBody, "renderFooter:", "renderActions:")
	for _, want := range []string{
		"Add to project",
		"U.addToProjectModal",
		"Uninstall",
	} {
		if !strings.Contains(storeModalBody, want) {
			t.Errorf("web/dist/screens/store.js catalog() openEntityModal renderFooter missing %q", want)
		}
	}

	updatesSrc := readDistFile(t, "screens/updates.js")
	if errs := lintWebFile("screens/updates.js", updatesSrc); len(errs) > 0 {
		t.Fatalf("web/dist/screens/updates.js lint violations: %v", errs)
	}
	rightBody := sliceBetween(t, "web/dist/screens/updates.js", updatesSrc, "const renderRight =", "wb = U.splitWorkbench(")
	for _, want := range []string{"Add to project", "U.addToProjectModal"} {
		if !strings.Contains(rightBody, want) {
			t.Errorf("web/dist/screens/updates.js renderRight actions missing %q", want)
		}
	}
	updatesModalBody := sliceBetween(t, "web/dist/screens/updates.js", updatesSrc, "openEntityModal(ctx, it,", "emptyTitle:")
	for _, want := range []string{"Add to project", "U.addToProjectModal"} {
		if !strings.Contains(updatesModalBody, want) {
			t.Errorf("web/dist/screens/updates.js openEntityModal renderFooter missing %q", want)
		}
	}
}

func TestGlobalAndProjectRemoveActions(t *testing.T) {
	globalSrc := readDistFile(t, "screens/global.js")
	if errs := lintWebFile("screens/global.js", globalSrc); len(errs) > 0 {
		t.Fatalf("web/dist/screens/global.js lint violations: %v", errs)
	}
	for _, want := range []string{
		"removeFromGlobal",
		"/api/v1/global/apps/",
		"/remove",
		"Remove from Global",
	} {
		if !strings.Contains(globalSrc, want) {
			t.Errorf("web/dist/screens/global.js missing %q", want)
		}
	}

	projSrc := readDistFile(t, "screens/projects.js")
	if errs := lintWebFile("screens/projects.js", projSrc); len(errs) > 0 {
		t.Fatalf("web/dist/screens/projects.js lint violations: %v", errs)
	}
	for _, want := range []string{
		"removeFromProject",
		"/apps/",
		"/remove",
		"Remove from project",
	} {
		if !strings.Contains(projSrc, want) {
			t.Errorf("web/dist/screens/projects.js missing %q", want)
		}
	}
}

func TestAddToProjectModalAppRemoveEndpointAndSearch(t *testing.T) {
	appSrc := readDistFile(t, "app.js")
	if errs := lintWebFile("app.js", appSrc); len(errs) > 0 {
		t.Fatalf("web/dist/app.js lint violations: %v", errs)
	}
	addBody := sliceBetween(t, "web/dist/app.js", appSrc, "function addToProjectModal(", "function uninstallAppModal(")
	for _, want := range []string{
		"/api/v1/global/apps/",
		"/api/v1/projects/",
		"/apps/",
		"/remove",
		"removeFromConfig",
	} {
		if !strings.Contains(addBody, want) {
			t.Errorf("web/dist/app.js addToProjectModal missing %q", want)
		}
	}
	if !reUIFixesPresetObjFields.MatchString(addBody) {
		t.Errorf("web/dist/app.js addToProjectModal must handle { app, name } preset objects")
	}
	if !reUIFixesSearchInputType.MatchString(addBody) {
		t.Errorf("web/dist/app.js addToProjectModal missing live search input (type: \"search\")")
	}

	uninstallBody := sliceBetween(t, "web/dist/app.js", appSrc, "function uninstallAppModal(", "function splitWorkbench(")
	if !reUIFixesUninstallConfigs.MatchString(uninstallBody) {
		t.Errorf("web/dist/app.js uninstallAppModal must note removal from Global and project configs")
	}
	if !strings.Contains(strings.ToLower(uninstallBody), "remov") {
		t.Errorf("web/dist/app.js uninstallAppModal must explain that uninstalling removes app config entries")
	}
}

func TestProjectAddAppsModalSearch(t *testing.T) {
	projSrc := readDistFile(t, "screens/projects.js")
	addAppsBody := sliceBetween(t, "web/dist/screens/projects.js", projSrc, "function openAddAppsModal(", "function detail(")
	if !reUIFixesSearchInputType.MatchString(addAppsBody) {
		t.Errorf("web/dist/screens/projects.js openAddAppsModal missing search input (type: \"search\")")
	}
	if !strings.Contains(addAppsBody, "dg-proj-pick") {
		t.Errorf("web/dist/screens/projects.js openAddAppsModal missing dg-proj-pick checklist")
	}
	if !strings.Contains(addAppsBody, "hidden") {
		t.Errorf("web/dist/screens/projects.js openAddAppsModal must filter rows via hidden")
	}
	if !reUIFixesNoMatchEmptyMsg.MatchString(addAppsBody) {
		t.Errorf("web/dist/screens/projects.js openAddAppsModal missing empty-state message for zero matches")
	}
}

func TestModalFixedHeightsPreventJumping(t *testing.T) {
	appCSS := readDistFile(t, "app.css")
	desktop := desktopCSS(appCSS)

	entityModalRule, ok := cssRule(desktop, ".dg-modal:has(.dg-entity-modal)")
	if !ok {
		t.Fatalf("web/dist/app.css missing .dg-modal:has(.dg-entity-modal) rule")
	}
	compactEntityModal := compactCSS(entityModalRule)
	if !reUIFixesCSSHeightDecl.MatchString(compactEntityModal) {
		t.Errorf(".dg-modal:has(.dg-entity-modal) must declare fixed height:, got %q", entityModalRule)
	}
	if !reUIFixesCSSMinHeightDecl.MatchString(compactEntityModal) {
		t.Errorf(".dg-modal:has(.dg-entity-modal) must declare min-height:, got %q", entityModalRule)
	}

	entityBodyRule, ok := cssRule(desktop, ".dg-entity-modal-body")
	if !ok {
		t.Fatalf("web/dist/app.css missing .dg-entity-modal-body rule")
	}
	compactEntityBody := compactCSS(entityBodyRule)
	if !strings.Contains(compactEntityBody, "min-height:0") {
		t.Errorf(".dg-entity-modal-body must declare min-height:0, got %q", entityBodyRule)
	}
	if strings.Contains(compactEntityBody, "max-height:52vh") {
		t.Errorf(".dg-entity-modal-body must not cap height with max-height:52vh, got %q", entityBodyRule)
	}

	projPickRule, ok := cssRule(desktop, ".dg-proj-pick")
	if !ok {
		t.Fatalf("web/dist/app.css missing .dg-proj-pick rule")
	}
	if !reUIFixesCSSHeightDecl.MatchString(compactCSS(projPickRule)) {
		t.Errorf(".dg-proj-pick must declare fixed height:, got %q", projPickRule)
	}
	if _, ok := cssRule(desktop, ".dg-proj-pick [hidden]"); !ok {
		t.Errorf("web/dist/app.css missing .dg-proj-pick [hidden] rule")
	}

	loadingRule, ok := cssRule(desktop, ".dg-modal-pick-loading")
	if !ok {
		t.Errorf("web/dist/app.css missing .dg-modal-pick-loading rule")
	} else if !reUIFixesCSSMinHeightDecl.MatchString(compactCSS(loadingRule)) {
		t.Errorf(".dg-modal-pick-loading must declare min-height:, got %q", loadingRule)
	}

	srcListRule, ok := cssRule(desktop, ".dg-src-list")
	if !ok {
		t.Fatalf("web/dist/app.css missing .dg-src-list rule")
	}
	if !reUIFixesCSSMinHeightDecl.MatchString(compactCSS(srcListRule)) {
		t.Errorf(".dg-src-list must declare min-height:, got %q", srcListRule)
	}

	appSrc := readDistFile(t, "app.js")
	if !strings.Contains(appSrc, "dg-modal-pick-loading") {
		t.Errorf("web/dist/app.js must wrap modal loading skeleton in dg-modal-pick-loading")
	}
	projSrc := readDistFile(t, "screens/projects.js")
	if !strings.Contains(projSrc, "dg-modal-pick-loading") {
		t.Errorf("web/dist/screens/projects.js must wrap modal loading skeleton in dg-modal-pick-loading")
	}
}
