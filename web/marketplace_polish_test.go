package web_test

import (
	"regexp"
	"strings"
	"testing"
)

func TestMarketplacePolishCardStripesAndHoverCSS(t *testing.T) {
	src := readDistFile(t, "app.css")
	if errs := lintWebFile("app.css", src); len(errs) > 0 {
		t.Fatalf("web/dist/app.css lint violations: %v", errs)
	}

	for _, sel := range []string{".dg-card-preset", ".dg-card-skill", ".dg-card-harness"} {
		rule, ok := cssRule(src, sel)
		if !ok {
			t.Errorf("web/dist/app.css missing %s rule", sel)
			continue
		}
		if strings.Contains(compactCSS(rule), "inset4px00") || strings.Contains(rule, "inset 4px 0 0") {
			t.Errorf("web/dist/app.css %s must not contain inset 4px 0 0 accent stripe, got %q", sel, rule)
		}
	}

	hoverRule, ok := cssRule(src, ".dg-card-app:hover")
	if !ok {
		t.Fatalf("web/dist/app.css missing .dg-card-app:hover rule")
	}
	if !strings.Contains(hoverRule, "inset 4px 0 0") {
		t.Errorf("web/dist/app.css .dg-card-app:hover must preserve inset 4px 0 0 stripe, got %q", hoverRule)
	}
	if !strings.Contains(hoverRule, "var(--role-accent") {
		t.Errorf("web/dist/app.css .dg-card-app:hover must use var(--role-accent, got %q", hoverRule)
	}
}

func TestMarketplacePolishEntityModalSizingCSS(t *testing.T) {
	src := readDistFile(t, "app.css")
	if errs := lintWebFile("app.css", src); len(errs) > 0 {
		t.Fatalf("web/dist/app.css lint violations: %v", errs)
	}

	rule, ok := cssRule(desktopCSS(src), ".dg-modal:has(.dg-entity-modal)")
	if !ok {
		t.Fatalf("web/dist/app.css missing .dg-modal:has(.dg-entity-modal) rule")
	}
	compact := compactCSS(rule)
	for _, want := range []string{
		"clamp(640px,70vw,1280px)",
		"clamp(560px,70vh,960px)",
		"min-height:",
	} {
		if !strings.Contains(compact, want) {
			t.Errorf("web/dist/app.css .dg-modal:has(.dg-entity-modal) missing %q, got %q", want, rule)
		}
	}
}

func extractJSFunctionBody(src, signature string) (string, bool) {
	idx := strings.Index(src, signature)
	if idx < 0 {
		return "", false
	}
	braceOpen := strings.IndexByte(src[idx:], '{')
	if braceOpen < 0 {
		return "", false
	}
	start := idx + braceOpen
	depth := 0
	for i := start; i < len(src); i++ {
		switch src[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return src[start : i+1], true
			}
		}
	}
	return "", false
}

func TestMarketplacePolishCatalogViewPresetScopeAndPills(t *testing.T) {
	src := readDistFile(t, "catalog-view.js")
	if errs := lintWebFile("catalog-view.js", src); len(errs) > 0 {
		t.Fatalf("web/dist/catalog-view.js lint violations: %v", errs)
	}

	presetFn, ok := extractJSFunctionBody(src, "export function presetGroupOf(")
	if !ok {
		t.Fatalf("web/dist/catalog-view.js missing export function presetGroupOf(")
	}
	if strings.Contains(presetFn, "host-security") {
		t.Errorf("presetGroupOf must not use host-security tag heuristic, got:\n%s", presetFn)
	}

	reUnconditionalPlural := regexp.MustCompile(`dg-card-pill"\s*\}\s*,\s*` + "`" + `\$\{reqApps\.length\}\s+apps` + "`")
	if reUnconditionalPlural.MatchString(src) {
		t.Errorf("web/dist/catalog-view.js must not unconditionally render plural `${reqApps.length} apps`")
	}
	reSingularApp := regexp.MustCompile(`"1 app"|===\s*1\s*\?\s*"app"\s*:\s*"apps"`)
	if !reSingularApp.MatchString(src) {
		t.Errorf(`web/dist/catalog-view.js must handle singular "1 app" when app count is 1`)
	}

	if !strings.Contains(src, "showGroupPill") {
		t.Fatalf("web/dist/catalog-view.js missing showGroupPill option")
	}
	reGroupPillTrue := regexp.MustCompile(`showGroupPill\s*:\s*(true|activeCat\s*===\s*"all")`)
	if !reGroupPillTrue.MatchString(src) {
		t.Errorf(`web/dist/catalog-view.js must enable showGroupPill only in "all" view`)
	}
	if presetsIdx := strings.Index(src, `activeCat === "presets"`); presetsIdx >= 0 {
		allIdx := strings.Index(src[presetsIdx:], `activeCat === "all"`)
		if allIdx > 0 {
			presetsBranch := src[presetsIdx : presetsIdx+allIdx]
			if strings.Contains(presetsBranch, "showGroupPill: true") {
				t.Errorf(`web/dist/catalog-view.js must not pass showGroupPill: true in grouped "presets" view`)
			}
		}
	}
}
