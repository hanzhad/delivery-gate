package web_test

import (
	"regexp"
	"strings"
	"testing"
)

var reStringOnlyPresetFilter = regexp.MustCompile(`\.filter\(\s*\(\s*\w+\s*\)\s*=>\s*\w+\s*!==\s*(?:it\.name|name)\s*\)`)

func TestSharedPresetRefHelpersExportedAndUsed(t *testing.T) {
	appSrc := readDistFile(t, "app.js")
	if errs := lintWebFile("app.js", appSrc); len(errs) > 0 {
		t.Fatalf("web/dist/app.js lint violations: %v", errs)
	}
	for _, want := range []string{
		"const matchesPresetRef=",
		"const removePresetRef=",
		"entry.app",
		"entry.name",
		"matchesPresetRef,removePresetRef",
	} {
		if !strings.Contains(appSrc, want) {
			t.Errorf("web/dist/app.js missing %q", want)
		}
	}
	addBody := sliceBetween(t, "web/dist/app.js", appSrc, "function addToProjectModal(", "function uninstallAppModal(")
	for _, want := range []string{"removePresetRef(", "matchesPresetRef("} {
		if !strings.Contains(addBody, want) {
			t.Errorf("web/dist/app.js addToProjectModal missing %q", want)
		}
	}
	if reStringOnlyPresetFilter.MatchString(addBody) {
		t.Errorf("web/dist/app.js addToProjectModal must not filter presets by string equality only")
	}

	globalSrc := readDistFile(t, "screens/global.js")
	if !strings.Contains(globalSrc, "U.removePresetRef(") {
		t.Errorf("web/dist/screens/global.js removeFromGlobal must use U.removePresetRef")
	}
	if reStringOnlyPresetFilter.MatchString(globalSrc) {
		t.Errorf("web/dist/screens/global.js must not filter presets by string equality only")
	}

	projSrc := readDistFile(t, "screens/projects.js")
	if !strings.Contains(projSrc, "U.removePresetRef(") {
		t.Errorf("web/dist/screens/projects.js removeFromProject must use U.removePresetRef")
	}
	if reStringOnlyPresetFilter.MatchString(projSrc) {
		t.Errorf("web/dist/screens/projects.js must not filter presets by string equality only")
	}

	updatesSrc := readDistFile(t, "screens/updates.js")
	for _, want := range []string{"U.matchesPresetRef(", "U.removePresetRef("} {
		if !strings.Contains(updatesSrc, want) {
			t.Errorf("web/dist/screens/updates.js toggleGlobal missing %q", want)
		}
	}
	if reStringOnlyPresetFilter.MatchString(updatesSrc) {
		t.Errorf("web/dist/screens/updates.js must not filter presets by string equality only")
	}
}
