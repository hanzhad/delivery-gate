package web_test

import (
	"strings"
	"testing"
)

func TestUpdatesScreenSummaryBannerAndUpdateAllContract(t *testing.T) {
	src := readDistFile(t, "screens/updates.js")
	lower := strings.ToLower(src)

	if !strings.Contains(lower, "available updates") {
		t.Errorf("web/dist/screens/updates.js must render an Available Updates summary banner")
	}
	for _, tok := range []string{
		"pending_default_global_presets",
		"update_available",
		"removed_from_source",
		"/api/v1/updates/all",
	} {
		if !strings.Contains(src, tok) {
			t.Errorf("web/dist/screens/updates.js missing required update summary token %q", tok)
		}
	}
	if !strings.Contains(lower, "update all") {
		t.Errorf("web/dist/screens/updates.js must label its bulk update CTA as Update All")
	}
}

func TestGlobalAndUpdatesScreensShadowedSystemPathUACButton(t *testing.T) {
	for _, file := range []string{"screens/global.js", "screens/updates.js"} {
		src := readDistFile(t, file)
		for _, tok := range []string{
			"SHADOWED_BY_SYSTEM_PATH",
			"Enable system-wide (Admin)",
			"/api/v1/global/harnesses/",
			"elevate_system_path",
		} {
			if !strings.Contains(src, tok) {
				t.Errorf("web/dist/%s missing required UAC elevation token %q", file, tok)
			}
		}
	}
}