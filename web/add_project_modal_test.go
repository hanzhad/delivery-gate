package web_test

import (
	"regexp"
	"strings"
	"testing"
)

var (
	reModalCheckboxInput    = regexp.MustCompile(`type\s*:\s*["']checkbox["']`)
	reModalSelectElement    = regexp.MustCompile(`el\(\s*["']select["']`)
	reModalOptionElement    = regexp.MustCompile(`el\(\s*["']option["']`)
	reModalAppUsageURL      = regexp.MustCompile(`/api/v1/apps/\$\{enc\(name\)\}/usage`)
	reModalConfirmOwner     = regexp.MustCompile(`confirm_owner\s*:\s*true`)
	reModalMultiSubmit      = regexp.MustCompile(`Promise\.allSettled|\bfor\s*\(`)
	reModalUsageGlobal      = regexp.MustCompile(`\.global\b`)
	reModalHTTPPut          = regexp.MustCompile(`method\s*:\s*["']PUT["']`)
	reModalEnabledTrue      = regexp.MustCompile(`enabled\s*:\s*true`)
	reModalInlineStyle      = regexp.MustCompile(`\bstyle\s*:|\.style\b`)
	reModalProjectAddURL    = regexp.MustCompile(`/api/v1/projects/\$\{enc\([^)]+\)\}/apps/add`)
	reModalProjectConfigURL = regexp.MustCompile(`/api/v1/projects/\$\{enc\([^)]+\)\}/config`)
	reModalToLowerCase      = regexp.MustCompile(`\.toLowerCase\(\)`)
	reModalCheckedProp      = regexp.MustCompile(`\bchecked\s*:`)
	reModalDisabledProp     = regexp.MustCompile(`\bdisabled\s*:`)
	reModalNegatedAdded     = regexp.MustCompile(`!\s*[a-zA-Z_$][\w$]*\.added\b|!==\s*[a-zA-Z_$][\w$]*\.added\b`)
	reModalDeleteApp        = regexp.MustCompile(`\bdelete\s+[a-zA-Z_$][\w$.]*apps\[[^\]]+\]`)
	reGlobalOnDoneProp      = regexp.MustCompile(`\bonDone\b\s*:\s*([a-zA-Z_$][\w$]*)?`)
	reClearGlCache          = regexp.MustCompile(`\bglCache\s*=\s*null\b`)
	reCallLoad              = regexp.MustCompile(`\bload\s*\(\s*\)`)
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

func extractCallExpr(t *testing.T, src, prefix string) string {
	t.Helper()
	start := strings.Index(src, prefix)
	if start < 0 {
		t.Fatalf("missing call %q", prefix)
	}
	openIdx := strings.Index(src[start:], "(")
	if openIdx < 0 {
		t.Fatalf("missing opening parenthesis for %q", prefix)
	}
	depth := 0
	for i := start + openIdx; i < len(src); i++ {
		switch src[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return src[start : i+1]
			}
		}
	}
	t.Fatalf("unbalanced parentheses in call %q", prefix)
	return ""
}

func extractCheckboxInputCall(t *testing.T, modal string) string {
	t.Helper()
	loc := reModalCheckboxInput.FindStringIndex(modal)
	if loc == nil {
		t.Fatalf("addToProjectModal missing checkbox input")
	}
	start := strings.LastIndex(modal[:loc[0]], "el(")
	if start < 0 {
		t.Fatalf("addToProjectModal missing el(...) around checkbox input")
	}
	return extractCallExpr(t, modal[start:], "el(")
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

func TestAddToProjectModalInteractiveTwoWayCheckboxes(t *testing.T) {
	appJS := readDistFile(t, "app.js")
	modal := extractAddToProjectModalBlock(t, appJS)
	cbCall := extractCheckboxInputCall(t, modal)

	if !reModalCheckedProp.MatchString(cbCall) {
		t.Errorf("addToProjectModal checkbox must initialize checked state for Global and already-added projects")
	}
	if reModalDisabledProp.MatchString(cbCall) {
		t.Errorf("addToProjectModal checkbox must stay interactive (not disabled) so users can uncheck Global or added projects")
	}
	if !strings.Contains(modal, `"Added"`) && !strings.Contains(modal, `'Added'`) {
		t.Errorf("addToProjectModal must preserve the \"Added\" badge on already-configured targets")
	}
}

func TestAddToProjectModalTracksAdditionsAndRemovalsWithConfirmation(t *testing.T) {
	appJS := readDistFile(t, "app.js")
	modal := extractAddToProjectModalBlock(t, appJS)

	if !reModalNegatedAdded.MatchString(modal) {
		t.Errorf("addToProjectModal must compute additions and removals relative to initial target.added state")
	}
	if !strings.Contains(modal, ".disabled") && !strings.Contains(modal, "disabled:") {
		t.Errorf("addToProjectModal must disable the submit button when zero net changes exist")
	}
	if !strings.Contains(modal, "ctx.confirmOwner(") {
		t.Errorf("addToProjectModal must trigger ctx.confirmOwner(...) before executing when removals > 0")
	}
	if !strings.Contains(modal, "onConfirm") {
		t.Errorf("addToProjectModal ctx.confirmOwner call must provide an onConfirm handler")
	}
}

func TestAddToProjectModalSupportsGlobalAndProjectRemoval(t *testing.T) {
	appJS := readDistFile(t, "app.js")
	modal := extractAddToProjectModalBlock(t, appJS)

	if !reModalDeleteApp.MatchString(modal) {
		t.Errorf("addToProjectModal must remove apps from config via delete <cfg>.apps[name]")
	}
	if !strings.Contains(modal, "/api/v1/global/config") || !reModalHTTPPut.MatchString(modal) {
		t.Errorf("addToProjectModal must PUT /api/v1/global/config when removing from Global")
	}
	if !reModalProjectConfigURL.MatchString(modal) {
		t.Errorf("addToProjectModal must GET and PUT /api/v1/projects/${enc(...)}/config when removing from a project")
	}
	if !reModalConfirmOwner.MatchString(modal) {
		t.Errorf("addToProjectModal removal PUT requests must send confirm_owner: true")
	}
}

func TestGlobalScreenAddToProjectModalRefreshesCacheOnDone(t *testing.T) {
	globalJS := readDistFile(t, "screens/global.js")
	call := extractCallExpr(t, globalJS, "U.addToProjectModal(")

	m := reGlobalOnDoneProp.FindStringSubmatch(call)
	if m == nil {
		t.Fatalf("web/dist/screens/global.js must pass an onDone callback to U.addToProjectModal")
	}

	callbackBody := call
	if helperName := m[1]; helperName != "" {
		decl := "const " + helperName + " ="
		idx := strings.Index(globalJS, decl)
		if idx < 0 {
			decl = "function " + helperName + "("
			idx = strings.Index(globalJS, decl)
		}
		if idx >= 0 {
			end := idx + 300
			if end > len(globalJS) {
				end = len(globalJS)
			}
			callbackBody = globalJS[idx:end]
		}
	}

	if !reClearGlCache.MatchString(callbackBody) {
		t.Errorf("web/dist/screens/global.js U.addToProjectModal onDone must clear glCache (glCache = null)")
	}
	if !reCallLoad.MatchString(callbackBody) {
		t.Errorf("web/dist/screens/global.js U.addToProjectModal onDone must reload Global via load()")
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