package web_test

import (
	"regexp"
	"strings"
	"testing"
)

var (
	rePresetInstallKind = regexp.MustCompile(`"/api/v1/store/install"[^;]{0,160}kind\s*:`)
	rePresetRemoveKind  = regexp.MustCompile(`"/api/v1/store/remove"[^;]{0,160}kind\s*:`)
)

func TestStoreScreenPresetInstallAndUninstallActions(t *testing.T) {
	src := readDistFile(t, "screens/store.js")

	if errs := lintWebFile("screens/store.js", src); len(errs) > 0 {
		t.Errorf("lintWebFile(screens/store.js) errors: %v", errs)
	}

	if primCount := len(rePrimaryCTA.FindAllString(src, -1)); primCount > 3 {
		t.Errorf("web/dist/screens/store.js defines %d primary CTAs, want <= 3", primCount)
	}

	if !strings.Contains(src, "U.uninstallAppModal") {
		t.Errorf("web/dist/screens/store.js must retain U.uninstallAppModal contract")
	}

	for _, forbidden := range []string{
		`ent.entityType !== "preset"`,
		`it.entityType === "preset"`,
		`curKind !== "preset"`,
	} {
		if strings.Contains(src, forbidden) {
			t.Errorf("web/dist/screens/store.js must not hide install/uninstall actions for presets (found %q)", forbidden)
		}
	}

	installMatches := rePresetInstallKind.FindAllString(src, -1)
	if len(installMatches) < 3 {
		t.Errorf("expected /api/v1/store/install calls in catalog card, entity modal, and detail header to send kind; found %d matches: %v", len(installMatches), installMatches)
	}

	if !rePresetRemoveKind.MatchString(src) && !strings.Contains(src, `kind: "preset"`) && !strings.Contains(src, `kind: ent.entityType`) && !strings.Contains(src, `kind: curKind`) {
		t.Errorf("web/dist/screens/store.js must send kind on /api/v1/store/remove for presets")
	}

	detailIdx := strings.Index(src, "function detail(")
	if detailIdx < 0 {
		t.Fatalf("web/dist/screens/store.js missing detail() function")
	}
	detail := src[detailIdx:]
	if !rePresetInstallKind.MatchString(detail) {
		t.Errorf("web/dist/screens/store.js detail() /api/v1/store/install must include kind")
	}
}
