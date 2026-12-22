package web_test

import (
	"regexp"
	"strings"
	"testing"
)

var (
	rePresetExport          = regexp.MustCompile(`export\s+(?:function|const)\s+renderPreset\b`)
	rePresetAppsTabID       = regexp.MustCompile(`id\s*:\s*["']apps["']`)
	reAppImportRenderPreset = regexp.MustCompile(`import\s*\{[^}]*\brenderPreset\b[^}]*\}\s*from\s*["']\./screens/preset\.js["']`)
	reAppRegisterPreset     = regexp.MustCompile(`\bpreset\s*:\s*renderPreset\b`)
	reUpdatesHeaderSet      = regexp.MustCompile(`U\.set\(\s*header,`)
)

func TestUpdatesScreenCompactEngineHeader(t *testing.T) {
	src := readDistFile(t, "screens/updates.js")

	if strings.Contains(src, `U.crd("Engine",`) {
		t.Errorf("web/dist/screens/updates.js must not render standalone U.crd(\"Engine\", ...) card")
	}

	loc := reUpdatesHeaderSet.FindStringIndex(src)
	if loc == nil {
		t.Fatalf("web/dist/screens/updates.js missing U.set(header, ...) call")
	}
	headerBlock := src[loc[0]:]
	if end := strings.Index(headerBlock, ");"); end > 0 {
		headerBlock = headerBlock[:end+2]
	}
	for _, want := range []string{"current_version", "update_available", "platform"} {
		if !strings.Contains(headerBlock, want) {
			t.Errorf("web/dist/screens/updates.js U.set(header, ...) must render Engine %q compactly", want)
		}
	}

	if primCount := len(rePrimaryCTA.FindAllString(src, -1)); primCount > 1 {
		t.Errorf("web/dist/screens/updates.js defines %d primary CTAs, want <= 1", primCount)
	}
	if m := reNullInReplaceChildren.FindString(src); m != "" {
		t.Errorf("web/dist/screens/updates.js passes nullable ternary directly to replaceChildren: %s", m)
	}
}

func TestEntityInspectorPresetAppsTabContract(t *testing.T) {
	src := readDistFile(t, "entity-inspector.js")

	if !rePresetAppsTabID.MatchString(src) {
		t.Errorf("web/dist/entity-inspector.js must define the preset Apps tab with id: \"apps\"")
	}
	for _, want := range []string{
		"/api/v1/presets/inspect",
		`"Open preset"`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("web/dist/entity-inspector.js missing required preset token %q", want)
		}
	}
	if m := reNullInReplaceChildren.FindString(src); m != "" {
		t.Errorf("web/dist/entity-inspector.js passes nullable ternary directly to replaceChildren: %s", m)
	}
}

func TestPresetWorkbenchScreenContract(t *testing.T) {
	src := readDistFile(t, "screens/preset.js")

	if !rePresetExport.MatchString(src) {
		t.Errorf("web/dist/screens/preset.js must export renderPreset")
	}
	for _, want := range []string{
		"U.splitWorkbench(",
		"EntityInspector(",
		"U.crumb(",
		"/api/v1/presets/inspect",
		`"Included Presets"`,
		`"Adapters"`,
		`"Apps"`,
		`"Skills"`,
		"trail",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("web/dist/screens/preset.js missing required contract token %q", want)
		}
	}
	if count := strings.Count(src, "U.splitWorkbench("); count != 1 {
		t.Errorf("web/dist/screens/preset.js calls U.splitWorkbench( %d times, want exactly 1 (no nesting)", count)
	}
	if primCount := len(rePrimaryCTA.FindAllString(src, -1)); primCount > 1 {
		t.Errorf("web/dist/screens/preset.js defines %d primary CTAs, want <= 1", primCount)
	}
	if m := reNullInReplaceChildren.FindString(src); m != "" {
		t.Errorf("web/dist/screens/preset.js passes nullable ternary directly to replaceChildren: %s", m)
	}
}

func TestAppRouterPresetRouteAndQueryParsing(t *testing.T) {
	src := readDistFile(t, "app.js")

	if !reAppImportRenderPreset.MatchString(src) {
		t.Errorf("web/dist/app.js must import renderPreset from ./screens/preset.js")
	}
	if !reAppRegisterPreset.MatchString(src) {
		t.Errorf("web/dist/app.js must register preset: renderPreset in routes")
	}
	if !strings.Contains(src, "URLSearchParams") || !strings.Contains(src, "query") {
		t.Errorf("web/dist/app.js must parse query using URLSearchParams from location.hash")
	}
}

func TestGlobalScreenIncludesPresetsSection(t *testing.T) {
	src := readDistFile(t, "screens/global.js")

	for _, want := range []string{
		`"Presets"`,
		"installed_presets",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("web/dist/screens/global.js missing required token %q", want)
		}
	}
}
