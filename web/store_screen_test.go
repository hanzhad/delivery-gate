package web_test

import (
	"regexp"
	"strings"
	"testing"
)

var (
	reStoreEntityInspectorImport = regexp.MustCompile(`import\s*\{[^}]*\bEntityInspector\b[^}]*\}\s*from\s*["']\.\./entity-inspector\.js["']`)
	reStoreURLForRoute           = regexp.MustCompile(`#/store/\$\{U\.enc\([^)]+\)\}/\$\{U\.enc\([^)]+\)\}/\$\{U\.enc\([^)]+\)\}`)
	reStoreCacheShortCircuit     = regexp.MustCompile(`if\s*\([^)]*catCache[^)]*\)\s*\{[^}]*\breturn\s*;`)
)

func TestStoreScreenWorkbenchAndEntityInspectorContract(t *testing.T) {
	src := readDistFile(t, "screens/store.js")

	if !reStoreEntityInspectorImport.MatchString(src) {
		t.Errorf("web/dist/screens/store.js must import EntityInspector from ../entity-inspector.js")
	}

	detailIdx := strings.Index(src, "function detail(")
	if detailIdx < 0 {
		t.Fatalf("web/dist/screens/store.js missing detail() function")
	}
	detail := src[detailIdx:]

	requiredDetailTokens := []string{
		"U.splitWorkbench(",
		"EntityInspector(",
		"urlFor",
		"installed",
		"githubUrl",
		"source",
		"filesAppName",
		"storeDocSource",
		"U.uninstallAppModal",
		"U.addToProjectModal",
	}
	for _, want := range requiredDetailTokens {
		if !strings.Contains(detail, want) {
			t.Errorf("web/dist/screens/store.js detail() missing required contract token %q", want)
		}
	}

	if !reStoreURLForRoute.MatchString(detail) {
		t.Errorf("web/dist/screens/store.js detail() urlFor must encode source, kind, and name into #/store/${U.enc(...)}/${U.enc(...)}/${U.enc(...)}")
	}

	if primCount := len(rePrimaryCTA.FindAllString(src, -1)); primCount > 3 {
		t.Errorf("web/dist/screens/store.js defines %d primary CTAs, want <= 3", primCount)
	}

	if m := reStoreCacheShortCircuit.FindString(src); m != "" {
		t.Errorf("web/dist/screens/store.js must revalidate cached store data on re-entry instead of returning early: %s", m)
	}

	if m := reNullInReplaceChildren.FindString(src); m != "" {
		t.Errorf("web/dist/screens/store.js passes nullable ternary directly to replaceChildren (renders literal 'null'): %s", m)
	}
}
