package web_test

import (
	"regexp"
	"strings"
	"testing"
)

var (
	reImportEntityInspector = regexp.MustCompile(`import\s*\{[^}]*\bEntityInspector\b[^}]*\}\s*from\s*["']\.\./entity-inspector\.js["']`)
	rePresetNamespaceKey    = regexp.MustCompile(`preset:`)
	reAppNamespaceKey       = regexp.MustCompile(`app:`)
)

func TestProjectsScreenSplitWorkbenchAndEntityInspector(t *testing.T) {
	src := readDistFile(t, "screens/projects.js")

	if !reImportEntityInspector.MatchString(src) {
		t.Errorf("web/dist/screens/projects.js must import EntityInspector from ../entity-inspector.js")
	}
	for _, want := range []string{
		"U.splitWorkbench(",
		"EntityInspector(",
		"pinnedRow",
		`"Project configuration"`,
		"U.configEditor(",
		"env_status",
		`"Presets"`,
		`"Adapters"`,
		`"Apps"`,
		`"Skills"`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("web/dist/screens/projects.js missing %q", want)
		}
	}

	if !rePresetNamespaceKey.MatchString(src) || !reAppNamespaceKey.MatchString(src) {
		t.Errorf("web/dist/screens/projects.js must namespace preset keys (preset:) and app keys (app:) to prevent collisions")
	}

	if primCount := len(rePrimaryCTA.FindAllString(src, -1)); primCount > 3 {
		t.Errorf("web/dist/screens/projects.js defines %d primary CTAs, want <= 3", primCount)
	}
}