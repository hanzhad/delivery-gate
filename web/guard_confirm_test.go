package web_test

import (
	"regexp"
	"strings"
	"testing"
)

var (
	reGuardDirectBannerToggle = regexp.MustCompile(`onToggle\s*:\s*\(\s*next\s*\)\s*=>\s*toggleGlobalApp\s*\(`)
	reGuardDirectBannerBtn    = regexp.MustCompile(`U\.btn\([^)]*=>\s*toggleGlobalApp\s*\(\s*ctx\s*,\s*g\.app\s*,\s*!on`)
	reGuardDirectListToggle   = regexp.MustCompile(`collectGlobalGroups\s*\(\s*data\s*,\s*\(\s*name\s*,\s*next\s*\)\s*=>\s*toggleGlobalApp\s*\(`)
	reGuardCancelPrimary      = regexp.MustCompile(`(?s)(?:U\.btn\(\s*["']Cancel["'][^;\n]{0,160}["']primary["']\s*\)|["']Cancel["'][^}]{0,160}variant\s*:\s*["']primary["']|variant\s*:\s*["']primary["'][^}]{0,160}["']Cancel["'])`)
	reGuardDisableSecondary   = regexp.MustCompile(`(?s)(?:U\.btn\(\s*["']Disable["'].{0,800}?["'](?:ghost|danger)["']\s*\)|["']Disable["'][^}]{0,200}variant\s*:\s*["'](?:ghost|danger)["']|variant\s*:\s*["'](?:ghost|danger)["'][^}]{0,200}["']Disable["'])`)
	reGuardPrimaryVariant     = regexp.MustCompile(`["']primary["']`)
	reGuardArmedDecl          = regexp.MustCompile(`\blet\s+armed\s*=\s*false\b`)
	reGuardArmedCheck         = regexp.MustCompile(`(?s)if\s*\(\s*!armed\s*\)\s*\{[^}]*armed\s*=\s*true[^}]*\breturn\b`)
	reGuardArmedLabel         = regexp.MustCompile(`(?i)["'][^"']*i am sure[^"']*disable[^"']*["']`)
	reGuardToggleFalse        = regexp.MustCompile(`toggleGlobalApp\s*\([^)]*,\s*false\b`)
	reGuardHostRisk           = regexp.MustCompile(`(?i)(?:host|global)[^;\n]{0,120}repositor`)
)

func extractGlobalFunctionBlock(t *testing.T, src, fnName string) string {
	t.Helper()
	markers := []string{
		"function " + fnName + "(",
		"async function " + fnName + "(",
		"export function " + fnName + "(",
	}
	start := -1
	for _, m := range markers {
		if idx := strings.Index(src, m); idx >= 0 {
			start = idx
			break
		}
	}
	if start < 0 {
		t.Fatalf("web/dist/screens/global.js missing function %s(", fnName)
	}
	block := src[start:]
	nextIdx := len(block)
	for _, sep := range []string{"\nfunction ", "\nasync function ", "\nexport function "} {
		if idx := strings.Index(block[1:], sep); idx > 0 && idx+1 < nextIdx {
			nextIdx = idx + 1
		}
	}
	return block[:nextIdx]
}

func TestGlobalGuardDisableInterceptedByConfirmModal(t *testing.T) {
	src := readDistFile(t, "screens/global.js")
	modal := extractGlobalFunctionBlock(t, src, "confirmDisableGuard")

	if !strings.Contains(modal, "ctx.openModal(") {
		t.Errorf("confirmDisableGuard must open a confirmation modal via ctx.openModal(")
	}

	banner := extractGlobalFunctionBlock(t, src, "systemProtectionBanner")
	if reGuardDirectBannerToggle.MatchString(banner) {
		t.Errorf("systemProtectionBanner toggle switch must intercept disable via confirmDisableGuard instead of calling toggleGlobalApp directly")
	}
	if reGuardDirectBannerBtn.MatchString(banner) {
		t.Errorf("systemProtectionBanner Disable button must intercept disable via confirmDisableGuard instead of calling toggleGlobalApp directly")
	}
	if !strings.Contains(banner, "confirmDisableGuard(") && !strings.Contains(banner, "requestToggleGuard(") && !strings.Contains(banner, "handleGuardToggle(") {
		t.Errorf("systemProtectionBanner must route disable actions through confirmDisableGuard")
	}

	renderBlock := extractGlobalFunctionBlock(t, src, "renderGlobal")
	if reGuardDirectListToggle.MatchString(renderBlock) {
		t.Errorf("collectGlobalGroups guard toggle callback must intercept disable via confirmDisableGuard instead of calling toggleGlobalApp directly")
	}
	if !strings.Contains(renderBlock, "confirmDisableGuard(") && !strings.Contains(renderBlock, "requestToggleGuard(") && !strings.Contains(renderBlock, "handleGuardToggle(") {
		t.Errorf("renderGlobal must route Global Guards disable actions through confirmDisableGuard")
	}
	if !strings.Contains(src, "toggleGlobalApp(") {
		t.Errorf("web/dist/screens/global.js must keep enabling guards direct via toggleGlobalApp(")
	}
}

func TestGlobalGuardDisableModalExplainsLostProtection(t *testing.T) {
	src := readDistFile(t, "screens/global.js")
	modal := extractGlobalFunctionBlock(t, src, "confirmDisableGuard")

	if !strings.Contains(modal, "U.Err(") {
		t.Errorf("confirmDisableGuard must render a danger callout via U.Err(...)")
	}
	if !reGuardHostRisk.MatchString(modal) {
		t.Errorf("confirmDisableGuard must warn about host-wide/global protection loss across repositories")
	}
	if !strings.Contains(modal, "Layer") || !strings.Contains(modal, ".layer") {
		t.Errorf("confirmDisableGuard must explain the Layer enforcement scope of the guard")
	}
	for _, token := range []string{"description", "ask_rules", "exec_only"} {
		if !strings.Contains(modal, token) {
			t.Errorf("confirmDisableGuard must surface guard metadata/rules token %q", token)
		}
	}
}

func TestGlobalGuardDisableModalButtonHierarchy(t *testing.T) {
	src := readDistFile(t, "screens/global.js")
	modal := extractGlobalFunctionBlock(t, src, "confirmDisableGuard")

	if !reGuardCancelPrimary.MatchString(modal) {
		t.Errorf(`confirmDisableGuard must render "Cancel" as the primary CTA ("primary")`)
	}
	if !strings.Contains(modal, "ctx.closeModal()") {
		t.Errorf("confirmDisableGuard Cancel button must close the modal via ctx.closeModal()")
	}
	if !reGuardDisableSecondary.MatchString(modal) {
		t.Errorf(`confirmDisableGuard must render the Disable button as secondary ("ghost" or "danger")`)
	}
	if got := len(reGuardPrimaryVariant.FindAllString(modal, -1)); got != 1 {
		t.Errorf(`confirmDisableGuard must have exactly 1 "primary" CTA (Cancel), got %d`, got)
	}
}

func TestGlobalGuardDisableModalTwoStepArming(t *testing.T) {
	src := readDistFile(t, "screens/global.js")
	modal := extractGlobalFunctionBlock(t, src, "confirmDisableGuard")

	if !reGuardArmedDecl.MatchString(modal) {
		t.Errorf("confirmDisableGuard must initialize two-step confirmation state with let armed = false")
	}
	if !reGuardArmedCheck.MatchString(modal) {
		t.Errorf("confirmDisableGuard first click must arm confirmation (if (!armed) { ... armed = true; ... return; }) without calling toggleGlobalApp")
	}
	if !reGuardArmedLabel.MatchString(modal) {
		t.Errorf(`confirmDisableGuard first click must update button label to "I am sure, disable"`)
	}
	if !reGuardToggleFalse.MatchString(modal) {
		t.Errorf("confirmDisableGuard second click must call toggleGlobalApp(..., false, ...)")
	}
	if strings.Count(modal, "ctx.closeModal()") < 2 {
		t.Errorf("confirmDisableGuard must close the modal on both Cancel and second-click disable completion")
	}
}
