package web_test

import (
	"strings"
	"testing"
)

func TestProjectsScreenRemoveButtonAndModal(t *testing.T) {
	src := readDistFile(t, "screens/projects.js")

	if errs := lintWebFile("screens/projects.js", src); len(errs) > 0 {
		t.Errorf("lintWebFile(screens/projects.js) reported issues: %v", errs)
	}
	if strings.Contains(src, "innerHTML") {
		t.Errorf("web/dist/screens/projects.js must not use innerHTML")
	}
	if strings.Contains(src, "style:") {
		t.Errorf("web/dist/screens/projects.js must not contain inline style:")
	}
	if primCount := len(rePrimaryCTA.FindAllString(src, -1)); primCount > 3 {
		t.Errorf("web/dist/screens/projects.js defines %d primary CTAs, want <= 3", primCount)
	}

	if !strings.Contains(src, `"Remove"`) && !strings.Contains(src, `'Remove'`) {
		t.Errorf("web/dist/screens/projects.js must render a \"Remove\" button")
	}
	if !strings.Contains(src, "ctx.openModal(") {
		t.Errorf("web/dist/screens/projects.js must open a confirmation modal for project removal")
	}
	for _, want := range []string{
		"/remove",
		"confirm_owner",
		"delete_config",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("web/dist/screens/projects.js remove flow missing %q", want)
		}
	}
	if !strings.Contains(src, `ctx.navigate("#/projects")`) &&
		!strings.Contains(src, `ctx.navigate('#/projects')`) &&
		!strings.Contains(src, "ctx.navigate(`#/projects`)") {
		t.Errorf("web/dist/screens/projects.js must navigate back to #/projects after removal")
	}
}
