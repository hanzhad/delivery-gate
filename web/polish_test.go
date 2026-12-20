package web_test

import (
	"regexp"
	"strings"
	"testing"
)

var reNullInReplaceChildren = regexp.MustCompile(`\.replaceChildren\([^;]*:\s*null\b`)

func TestNoRawNullInReplaceChildren(t *testing.T) {
	files := []string{
		"app.js",
		"screens/projects.js",
		"screens/global.js",
		"screens/store.js",
		"screens/updates.js",
	}
	for _, rel := range files {
		src := readDistFile(t, rel)
		if m := reNullInReplaceChildren.FindString(src); m != "" {
			t.Errorf("web/dist/%s passes nullable ternary directly to replaceChildren (renders literal 'null'): %s", rel, m)
		}
	}
}

func TestBackButtonUsesChevronLeft(t *testing.T) {
	icons := readDistFile(t, "icons.js")
	if !strings.Contains(icons, `"chevron-left"`) {
		t.Errorf("web/dist/icons.js missing chevron-left icon")
	}
	app := readDistFile(t, "app.js")
	if strings.Contains(app, `btn("Back",()=>navTo(back),"chevron-right"`) {
		t.Errorf("web/dist/app.js Back button still uses chevron-right instead of chevron-left")
	}
	if !strings.Contains(app, `"chevron-left"`) {
		t.Errorf("web/dist/app.js Back button must use chevron-left")
	}
}

func TestHumanProjectNamingAndDetailMarkdown(t *testing.T) {
	app := readDistFile(t, "app.js")
	if !strings.Contains(app, "projName") {
		t.Errorf("web/dist/app.js must export projName helper for human-friendly project names")
	}
	proj := readDistFile(t, "screens/projects.js")
	for _, want := range []string{"agents_md", "skill_md", "U.projName", "dg-split", "dg-side-list"} {
		if !strings.Contains(proj, want) {
			t.Errorf("web/dist/screens/projects.js missing %q", want)
		}
	}
	if strings.Contains(proj, `dg-${name}.md active.`) {
		t.Errorf("web/dist/screens/projects.js still uses stub text instead of rendering agents_md")
	}
}

func TestStickyHeaderInnerScrollSplitPaneAndResponsive(t *testing.T) {
	kit := readDistFile(t, "kit.css")
	if !strings.Contains(kit, "position:sticky") || !strings.Contains(kit, ".dg-header") {
		t.Errorf("web/dist/kit.css must pin .dg-header with position:sticky")
	}
	appCSS := readDistFile(t, "app.css")
	for _, want := range []string{".dg-scroll-list", "overflow-y:auto", ".dg-split", ".dg-side-list", "text-overflow:ellipsis", "flex-wrap:nowrap", "min-width:0"} {
		if !strings.Contains(appCSS, want) {
			t.Errorf("web/dist/app.css missing layout/responsive rule %q", want)
		}
	}
}

func TestScrollListsFillViewportAndHeaderAligns(t *testing.T) {
	appCSS := readDistFile(t, "app.css")
	if strings.Contains(appCSS, "540px") {
		t.Errorf("web/dist/app.css must not cap .dg-scroll-list at fixed 540px")
	}
	for _, want := range []string{".dg-scroll-list--full", "calc(100vh", ".dg-header>.dg-rb"} {
		if !strings.Contains(appCSS, want) {
			t.Errorf("web/dist/app.css missing viewport-height/header-alignment rule %q", want)
		}
	}
	proj := readDistFile(t, "screens/projects.js")
	if !strings.Contains(proj, "dg-scroll-list--full") {
		t.Errorf("web/dist/screens/projects.js must use dg-scroll-list--full for Projects list")
	}
	store := readDistFile(t, "screens/store.js")
	if !strings.Contains(store, "dg-scroll-list--full") {
		t.Errorf("web/dist/screens/store.js must use dg-scroll-list--full for Store catalog")
	}
}
