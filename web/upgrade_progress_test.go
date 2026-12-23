package web_test

import (
	"strings"
	"testing"
)

func TestUpgradeProgressAndRelaunchUIContract(t *testing.T) {
	upgradeSrc := readDistFile(t, "screens/upgrade.js")
	if errs := lintWebFile("screens/upgrade.js", upgradeSrc); len(errs) > 0 {
		t.Fatalf("web/dist/screens/upgrade.js lint violations: %v", errs)
	}
	for _, want := range []string{
		"/api/v1/updates/upgrade/start",
		"/api/v1/updates/upgrade/status",
		"/api/v1/app/relaunch",
		"relaunch",
		"dg-progress",
	} {
		if !strings.Contains(upgradeSrc, want) {
			t.Errorf("web/dist/screens/upgrade.js missing token %q", want)
		}
	}
	if !strings.Contains(upgradeSrc, "<progress") && !strings.Contains(upgradeSrc, `"progress"`) {
		t.Errorf("web/dist/screens/upgrade.js must render a <progress> element")
	}
	if strings.Contains(upgradeSrc, "innerHTML") {
		t.Errorf("web/dist/screens/upgrade.js must not use innerHTML")
	}
	if strings.Contains(upgradeSrc, "style:") {
		t.Errorf("web/dist/screens/upgrade.js must not use inline style:")
	}
	if primCount := len(rePrimaryCTA.FindAllString(upgradeSrc, -1)); primCount > 1 {
		t.Errorf("web/dist/screens/upgrade.js defines %d primary CTAs, want <= 1", primCount)
	}

	appCSS := readDistFile(t, "app.css")
	if errs := lintWebFile("app.css", appCSS); len(errs) > 0 {
		t.Fatalf("web/dist/app.css lint violations: %v", errs)
	}
	if !strings.Contains(appCSS, ".dg-progress") {
		t.Errorf("web/dist/app.css missing .dg-progress selector")
	}
}
