package web_test

import (
	"regexp"
	"strings"
	"testing"
)

var (
	reGlobalEntityInspectorImport = regexp.MustCompile(`import\s*\{[^}]*\bEntityInspector\b[^}]*\}\s*from\s*["']\.\./entity-inspector\.js["']`)
	reGlobalSeenSet               = regexp.MustCompile(`(?:const|let)\s+seen\s*=\s*new\s+Set\s*\(`)
)

func TestGlobalScreenWorkbenchAndEntityInspectorContract(t *testing.T) {
	src := readDistFile(t, "screens/global.js")

	if !reGlobalEntityInspectorImport.MatchString(src) {
		t.Errorf("web/dist/screens/global.js must import EntityInspector from ../entity-inspector.js")
	}

	requiredTokens := []string{
		"U.splitWorkbench(",
		"EntityInspector(",
		"pinnedRow",
		`"Global configuration"`,
		`"__config__"`,
		"U.configEditor(",
		"history.replaceState",
		`"Global Skills"`,
		`"Global Guards"`,
		`"Global Rules"`,
		`"Global Apps"`,
		"used_in_global",
		"installed_apps",
		`"System Health"`,
		"openModal",
		`"Sync rules"`,
		"g.enabled",
		`"Enabled"`,
		`"Disabled"`,
		"exec_only",
	}
	for _, want := range requiredTokens {
		if !strings.Contains(src, want) {
			t.Errorf("web/dist/screens/global.js missing required contract token %q", want)
		}
	}

	if strings.Contains(src, "U.configPage(") {
		t.Errorf("web/dist/screens/global.js must render inline U.configEditor inside SplitWorkbench instead of separate U.configPage")
	}

	if strings.Contains(src, `"Installed on this PC"`) {
		t.Errorf(`web/dist/screens/global.js must not contain "Installed on this PC"`)
	}

	if !reGlobalSeenSet.MatchString(src) || !strings.Contains(src, "seen.has(") || !strings.Contains(src, "seen.add(") {
		t.Errorf("web/dist/screens/global.js must deduplicate items across groups using a seen Set (seen.has/seen.add)")
	}

	if primCount := len(rePrimaryCTA.FindAllString(src, -1)); primCount > 1 {
		t.Errorf("web/dist/screens/global.js defines %d primary CTAs, want <= 1", primCount)
	}

	if m := reNullInReplaceChildren.FindString(src); m != "" {
		t.Errorf("web/dist/screens/global.js passes nullable ternary directly to replaceChildren (renders literal 'null'): %s", m)
	}
}

func TestGlobalScreenRevalidatesCacheOnEntry(t *testing.T) {
	src := readDistFile(t, "screens/global.js")
	reCachedBranch := regexp.MustCompile(`if\s*\(\s*data\s*\)\s*\{[^}]*mountWorkbench\(\)[^}]*load\(\)[^}]*return;`)
	if !reCachedBranch.MatchString(src) {
		t.Errorf("web/dist/screens/global.js must revalidate glCache by calling load() after mountWorkbench() on cached entry")
	}
}
