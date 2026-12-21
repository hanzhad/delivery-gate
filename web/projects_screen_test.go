package web_test

import (
	"regexp"
	"strings"
	"testing"
)

var (
	reImportEntityInspector = regexp.MustCompile(`import\s*\{[^}]*\bEntityInspector\b[^}]*\}\s*from\s*["']\.\./entity-inspector\.js["']`)
	rePresetNamespaceKey    = regexp.MustCompile("`preset:\\$\\{")
	reAppNamespaceKey       = regexp.MustCompile("`app:\\$\\{")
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

func TestProjectsScreenStrongInvariants(t *testing.T) {
	proj := readDistFile(t, "screens/projects.js")
	if !strings.Contains(proj, "urlFor:") {
		t.Errorf("web/dist/screens/projects.js must pass urlFor to U.splitWorkbench for history.replaceState updates")
	}
	if !strings.Contains(proj, "U.enc(key)") || strings.Contains(proj, "U.enc(keyToName(key))") {
		t.Errorf("web/dist/screens/projects.js urlFor must encode the full namespaced key directly")
	}
	if regexp.MustCompile(`ctx\.navigate\([^)]*/item/`).MatchString(proj) {
		t.Errorf("web/dist/screens/projects.js must not remount via ctx.navigate for item switching")
	}

	grpIdx := strings.Index(proj, "function groupProjectItems(")
	if grpIdx < 0 {
		t.Fatalf("web/dist/screens/projects.js missing groupProjectItems")
	}
	grpEnd := strings.Index(proj[grpIdx:], "\nfunction ")
	grpBlock := proj[grpIdx:]
	if grpEnd > 0 {
		grpBlock = grpBlock[:grpEnd]
	}
	if !strings.Contains(grpBlock, "`preset:${") || !strings.Contains(grpBlock, "`app:${") {
		t.Errorf("groupProjectItems must construct namespaced preset: and app: keys")
	}

	appJS := readDistFile(t, "app.js")
	wb := extractSplitWorkbenchBlock(t, appJS)
	for _, want := range []string{"history.replaceState", "dg-split", "dg-side-list", "crd("} {
		if !strings.Contains(wb, want) {
			t.Errorf("web/dist/app.js splitWorkbench missing %q", want)
		}
	}

	ei := readDistFile(t, "entity-inspector.js")
	for _, want := range []string{`"README"`, `"Rules"`, `"Skill"`, `"Settings"`, `"Files"`, `"Open on GitHub"`, "FileViewer"} {
		if !strings.Contains(ei, want) {
			t.Errorf("web/dist/entity-inspector.js missing %q", want)
		}
	}
	kitJS := readDistFile(t, "kit.js")
	if !strings.Contains(kitJS, "JsonView") {
		t.Errorf("web/dist/kit.js FileViewer must retain JsonView wiring")
	}
}

var (
	reOpenConfigTonalBtn = regexp.MustCompile(`Button\(\{[^}]*label\s*:\s*"Open config"[^}]*variant\s*:\s*"tonal"|Button\(\{[^}]*variant\s*:\s*"tonal"[^}]*label\s*:\s*"Open config"`)
)

func TestProjectConfigErrorBannerHasOpenConfigButton(t *testing.T) {
	src := readDistFile(t, "screens/projects.js")
	for _, want := range []string{
		"config_error",
		"configBannerDismissed",
		"dg-eb",
		"alert-triangle",
		`"Open config"`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("web/dist/screens/projects.js missing %q for broken-config recovery banner", want)
		}
	}
	if !reOpenConfigTonalBtn.MatchString(src) {
		t.Errorf(`web/dist/screens/projects.js must render "Open config" as a tonal Button inside the broken-config banner`)
	}
	if !regexp.MustCompile(`!configBannerDismissed|configBannerDismissed\s*===\s*false`).MatchString(src) {
		t.Errorf("web/dist/screens/projects.js must gate U.configEditor behind explicit Open config click (configBannerDismissed guard) instead of auto-opening on config_error")
	}
	if primCount := len(rePrimaryCTA.FindAllString(src, -1)); primCount > 3 {
		t.Errorf("web/dist/screens/projects.js defines %d primary CTAs, want <= 3", primCount)
	}
}