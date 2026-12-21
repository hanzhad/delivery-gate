package web_test

import (
	"regexp"
	"strings"
	"testing"
)

var (
	reModalCheckboxInput = regexp.MustCompile(`type\s*:\s*["']checkbox["']`)
	reModalSelectElement = regexp.MustCompile(`el\(\s*["']select["']`)
	reModalOptionElement = regexp.MustCompile(`el\(\s*["']option["']`)
	reModalAppUsageURL   = regexp.MustCompile(`/api/v1/apps/\$\{enc\(name\)\}/usage`)
	reModalConfirmOwner  = regexp.MustCompile(`confirm_owner\s*:\s*true`)
	reModalMultiSubmit   = regexp.MustCompile(`Promise\.allSettled|\bfor\s*\(`)
	reModalUsageGlobal   = regexp.MustCompile(`\.global\b`)
	reModalHTTPPut       = regexp.MustCompile(`method\s*:\s*["']PUT["']`)
	reModalEnabledTrue   = regexp.MustCompile(`enabled\s*:\s*true`)
	reModalInlineStyle   = regexp.MustCompile(`\bstyle\s*:|\.style\b`)
	reModalProjectAddURL = regexp.MustCompile(`/api/v1/projects/\$\{enc\([^)]+\)\}/apps/add`)
	reModalToLowerCase   = regexp.MustCompile(`\.toLowerCase\(\)`)
)

func extractAddToProjectModalBlock(t *testing.T, appJS string) string {
	t.Helper()
	start := strings.Index(appJS, "function addToProjectModal(")
	if start < 0 {
		t.Fatalf("web/dist/app.js missing function addToProjectModal(")
	}
	block := appJS[start:]
	if end := strings.Index(block[1:], "\nfunction "); end > 0 {
		block = block[:end+1]
	}
	return block
}

func TestAddToProjectModalUsesCheckboxChecklist(t *testing.T) {
	appJS := readDistFile(t, "app.js")
	modal := extractAddToProjectModalBlock(t, appJS)

	if !strings.Contains(modal, "dg-proj-pick") {
		t.Errorf("addToProjectModal must render a .dg-proj-pick checklist container")
	}
	if !reModalCheckboxInput.MatchString(modal) {
		t.Errorf("addToProjectModal must render checkbox inputs (type:\"checkbox\")")
	}
	if reModalSelectElement.MatchString(modal) || reModalOptionElement.MatchString(modal) {
		t.Errorf("addToProjectModal must not use a single <select>/<option> dropdown")
	}
	if reModalInlineStyle.MatchString(modal) {
		t.Errorf("addToProjectModal must not use inline style properties")
	}
}

func TestAddToProjectModalUsageBadgesAndPathDeduplication(t *testing.T) {
	appJS := readDistFile(t, "app.js")
	modal := extractAddToProjectModalBlock(t, appJS)

	if !strings.Contains(modal, "/api/v1/projects") {
		t.Errorf("addToProjectModal must fetch /api/v1/projects")
	}
	if !reModalAppUsageURL.MatchString(modal) {
		t.Errorf("addToProjectModal must fetch /api/v1/apps/${enc(name)}/usage alongside /api/v1/projects")
	}
	if !strings.Contains(modal, `"Added"`) && !strings.Contains(modal, `'Added'`) {
		t.Errorf("addToProjectModal must mark already-configured targets with an \"Added\" badge")
	}
	if !strings.Contains(modal, "disabled") {
		t.Errorf("addToProjectModal must disable checkboxes for already-added targets and empty selections")
	}
	if !strings.Contains(modal, "project_root") || !reModalToLowerCase.MatchString(modal) {
		t.Errorf("addToProjectModal must deduplicate projects by case-insensitive project_root path")
	}
}

func TestAddToProjectModalMultiSubmitAndZeroSelectionGuard(t *testing.T) {
	appJS := readDistFile(t, "app.js")
	modal := extractAddToProjectModalBlock(t, appJS)

	if !reModalProjectAddURL.MatchString(modal) {
		t.Errorf("addToProjectModal must POST to /api/v1/projects/${enc(...)}/apps/add")
	}
	if !reModalConfirmOwner.MatchString(modal) {
		t.Errorf("addToProjectModal must send confirm_owner: true on submit")
	}
	if !reModalMultiSubmit.MatchString(modal) {
		t.Errorf("addToProjectModal must submit to all checked targets via Promise.allSettled or a sequential loop")
	}
	if !strings.Contains(modal, ".disabled") && !strings.Contains(modal, "disabled:") {
		t.Errorf("addToProjectModal must disable the submit button when zero targets are selected")
	}
}

func TestAddToProjectModalGlobalOptionAndConfigWiring(t *testing.T) {
	appJS := readDistFile(t, "app.js")
	modal := extractAddToProjectModalBlock(t, appJS)

	if !strings.Contains(modal, `"Global"`) && !strings.Contains(modal, `'Global'`) {
		t.Errorf("addToProjectModal must include a Global checkbox option")
	}
	if !strings.Contains(modal, `"Global config"`) && !strings.Contains(modal, `'Global config'`) {
		t.Errorf("addToProjectModal must show \"Global config\" subtitle for the Global option")
	}
	if !reModalUsageGlobal.MatchString(modal) {
		t.Errorf("addToProjectModal must check usage.global to mark Global as already Added")
	}
	if !strings.Contains(modal, "/api/v1/global") {
		t.Errorf("addToProjectModal must fetch GET /api/v1/global when Global is checked")
	}
	if !strings.Contains(modal, "/api/v1/global/config") {
		t.Errorf("addToProjectModal must PUT /api/v1/global/config when Global is checked")
	}
	if !reModalHTTPPut.MatchString(modal) {
		t.Errorf("addToProjectModal must use HTTP PUT for /api/v1/global/config")
	}
	if !reModalEnabledTrue.MatchString(modal) {
		t.Errorf("addToProjectModal must enable the app in global config (enabled: true)")
	}
}

func TestAddToProjectModalCSSRulesAndDesignConstraints(t *testing.T) {
	appCSS := readDistFile(t, "app.css")

	if _, ok := cssRule(desktopCSS(appCSS), ".dg-proj-pick"); !ok {
		t.Errorf("web/dist/app.css must define .dg-proj-pick styles")
	}
	if m := reHexColor.FindString(appCSS); m != "" {
		t.Errorf("web/dist/app.css must not contain raw hex color %s", m)
	}
	if reOnePxSolid.MatchString(appCSS) {
		t.Errorf("web/dist/app.css must not contain 1px solid borders")
	}
	if strings.Contains(appCSS, "calc(100vh") {
		t.Errorf("web/dist/app.css must not contain calc(100vh...) expressions")
	}
}
