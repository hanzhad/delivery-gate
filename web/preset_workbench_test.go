package web_test

import (
	"regexp"
	"strings"
	"testing"
)

var (
	rePresetExportRender     = regexp.MustCompile(`export\s+(?:(?:async\s+)?function|const)\s+renderPreset\b`)
	reAppImportRenderPreset  = regexp.MustCompile(`import\s*\{[^}]*\brenderPreset\b[^}]*\}\s*from\s*["']\./screens/preset\.js["']`)
	reAppRegisterPresetRoute = regexp.MustCompile(`\bpreset\s*:\s*renderPreset\b`)
)

func TestEntityInspectorAppsTabContract(t *testing.T) {
	src := readDistFile(t, "entity-inspector.js")

	requiredTokens := []string{
		`id: "apps"`,
		"/api/v1/presets/inspect",
		`"Open preset"`,
	}
	for _, want := range requiredTokens {
		if !strings.Contains(src, want) {
			t.Errorf("web/dist/entity-inspector.js missing required contract token %q", want)
		}
	}
}

func TestPresetScreenWorkbenchContract(t *testing.T) {
	src := readDistFile(t, "screens/preset.js")

	if !rePresetExportRender.MatchString(src) {
		t.Errorf("web/dist/screens/preset.js must export renderPreset")
	}

	if got := strings.Count(src, "U.splitWorkbench("); got != 1 {
		t.Errorf("web/dist/screens/preset.js calls U.splitWorkbench( %d times, want exactly 1 (no nested sidebars)", got)
	}

	requiredTokens := []string{
		"EntityInspector(",
		"U.crumb(",
		"/api/v1/presets/inspect",
		`"Included Presets"`,
		`"Adapters"`,
		`"Apps"`,
		`"Skills"`,
		"trail",
	}
	for _, want := range requiredTokens {
		if !strings.Contains(src, want) {
			t.Errorf("web/dist/screens/preset.js missing required contract token %q", want)
		}
	}

	if primCount := len(rePrimaryCTA.FindAllString(src, -1)); primCount > 1 {
		t.Errorf("web/dist/screens/preset.js defines %d primary CTAs, want <= 1", primCount)
	}
	if m := reNullInReplaceChildren.FindString(src); m != "" {
		t.Errorf("web/dist/screens/preset.js passes nullable ternary directly to replaceChildren (renders literal 'null'): %s", m)
	}
}

func TestAppRouterPresetRouteAndQueryContract(t *testing.T) {
	src := readDistFile(t, "app.js")

	if !reAppImportRenderPreset.MatchString(src) {
		t.Errorf("web/dist/app.js must import renderPreset from ./screens/preset.js")
	}
	if !reAppRegisterPresetRoute.MatchString(src) {
		t.Errorf("web/dist/app.js must register preset: renderPreset route")
	}
	if !strings.Contains(src, "URLSearchParams") || !strings.Contains(src, "query") {
		t.Errorf("web/dist/app.js must parse route query using URLSearchParams")
	}
}

func TestGlobalScreenPresetsContract(t *testing.T) {
	src := readDistFile(t, "screens/global.js")

	requiredTokens := []string{
		`"Presets"`,
		"installed_presets",
	}
	for _, want := range requiredTokens {
		if !strings.Contains(src, want) {
			t.Errorf("web/dist/screens/global.js missing required contract token %q", want)
		}
	}
}
