package web_test

import (
	"regexp"
	"strings"
	"testing"
)

var (
	reUpdatesEntityInspectorImport = regexp.MustCompile(`import\s*\{[^}]*\bEntityInspector\b[^}]*\}\s*from\s*["']\.\./entity-inspector\.js["']`)
	reUpdatesInstalledTrue         = regexp.MustCompile(`installed\s*:\s*true`)
	reUpdatesAppKey                = regexp.MustCompile("`app:\\$\\{|[\"']app:[\"']")
	reUpdatesPresetKey             = regexp.MustCompile("`preset:\\$\\{|[\"']preset:[\"']")
	reUpdatesURLRoute              = regexp.MustCompile("#/updates/[^\"'`]*\\$\\{U\\.enc\\(")
	reUpdatesInPlaceNavigate       = regexp.MustCompile("ctx\\.navigate\\(\\s*[\"'`]#/updates/")
	reUpdatesCacheShortCircuit     = regexp.MustCompile(`if\s*\([^)]*[Cc]ache[^)]*\)\s*\{[^}]*\breturn\s*;`)
)

func TestUpdatesScreenWorkbenchAndEntityInspectorContract(t *testing.T) {
	src := readDistFile(t, "screens/updates.js")

	if !reUpdatesEntityInspectorImport.MatchString(src) {
		t.Errorf("web/dist/screens/updates.js must import EntityInspector from ../entity-inspector.js")
	}

	requiredTokens := []string{
		"U.splitWorkbench(",
		"EntityInspector(",
		"urlFor",
		"githubUrl",
		"filesAppName",
		"storeDocSource",
		`"Re-register"`,
		`"Update app"`,
		`"Update preset"`,
		`"Update apps"`,
		`"Update presets"`,
		`"/api/v1/updates/all"`,
		`"Open in Store"`,
		"Source changed",
	}
	for _, want := range requiredTokens {
		if !strings.Contains(src, want) {
			t.Errorf("web/dist/screens/updates.js missing required contract token %q", want)
		}
	}

	if !reUpdatesInstalledTrue.MatchString(src) {
		t.Errorf("web/dist/screens/updates.js must pass installed: true to EntityInspector")
	}
	if !reUpdatesAppKey.MatchString(src) || !reUpdatesPresetKey.MatchString(src) {
		t.Errorf("web/dist/screens/updates.js must namespace app: and preset: keys to avoid collisions")
	}
	if !reUpdatesURLRoute.MatchString(src) {
		t.Errorf("web/dist/screens/updates.js urlFor must encode #/updates/app/<name> and #/updates/preset/<ref> routes with U.enc()")
	}
	if reUpdatesInPlaceNavigate.MatchString(src) {
		t.Errorf("web/dist/screens/updates.js must not call ctx.navigate for in-place #/updates/ item switching")
	}
	if primCount := len(rePrimaryCTA.FindAllString(src, -1)); primCount > 1 {
		t.Errorf("web/dist/screens/updates.js defines %d primary CTAs, want <= 1", primCount)
	}
	if m := reUpdatesCacheShortCircuit.FindString(src); m != "" {
		t.Errorf("web/dist/screens/updates.js must revalidate cached updates data on re-entry instead of returning early: %s", m)
	}
	if m := reNullInReplaceChildren.FindString(src); m != "" {
		t.Errorf("web/dist/screens/updates.js passes nullable ternary directly to replaceChildren (renders literal 'null'): %s", m)
	}
}
