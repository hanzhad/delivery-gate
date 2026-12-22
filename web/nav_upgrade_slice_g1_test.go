package web_test

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hanzhad/delivery-gate/internal/runtime"
	"github.com/hanzhad/delivery-gate/internal/server"
	"github.com/hanzhad/delivery-gate/web"
)

func TestSliceG1SourceSwitcherContract(t *testing.T) {
	src := readDistFile(t, "source-switcher.js")
	if errs := lintWebFile("source-switcher.js", src); len(errs) > 0 {
		t.Fatalf("web/dist/source-switcher.js lint violations: %v", errs)
	}
	for _, want := range []string{
		"export const SOURCE_OPTIONS",
		"export function matchesSource(",
		"export function SourceSwitcher(",
		`"all"`,
		`"All"`,
		`"official"`,
		`"Official"`,
		`"private"`,
		`"My Repos"`,
		`"local"`,
		`"Local"`,
		`"community"`,
		`"Community"`,
		"dg-source-switch",
		"dg-source-pill",
		`"aria-pressed"`,
		`role: "group"`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("web/dist/source-switcher.js missing contract token %q", want)
		}
	}
}

func TestSliceG1SemverHelperContract(t *testing.T) {
	src := readDistFile(t, "semver.js")
	if errs := lintWebFile("semver.js", src); len(errs) > 0 {
		t.Fatalf("web/dist/semver.js lint violations: %v", errs)
	}
	for _, want := range []string{
		"export function parseSemver(",
		"export function semverBump(",
		"export function bumpBadgeTone(",
		`"major"`,
		`"minor"`,
		`"patch"`,
		`"none"`,
		`"bump-major"`,
		`"bump-minor"`,
		`"bump-patch"`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("web/dist/semver.js missing contract token %q", want)
		}
	}
}

func TestSliceG1TopNavAndScreensContract(t *testing.T) {
	appSrc := readDistFile(t, "app.js")
	for _, want := range []string{
		`import { renderUpgrade } from "./screens/upgrade.js"`,
		`"Store"`,
		`"Installed"`,
		`"Upgrade"`,
		`"#/store"`,
		`"#/updates"`,
		`"#/upgrade"`,
		`"arrow-up-circle"`,
		`upgrade: renderUpgrade`,
	} {
		if !strings.Contains(appSrc, want) {
			t.Errorf("web/dist/app.js missing Slice G1 token %q", want)
		}
	}

	storeSrc := readDistFile(t, "screens/store.js")
	for _, want := range []string{
		"SourceSwitcher",
		"matchesSource",
		`from "../source-switcher.js"`,
	} {
		if !strings.Contains(storeSrc, want) {
			t.Errorf("web/dist/screens/store.js missing Slice G1 token %q", want)
		}
	}

	updatesSrc := readDistFile(t, "screens/updates.js")
	for _, want := range []string{
		"SourceSwitcher",
		"matchesSource",
		`from "../source-switcher.js"`,
		`U.h1("Installed")`,
		`"/api/v1/updates/all"`,
		"used_in_global",
		"dg-filter-toggle",
		`"Global"`,
		`"Update"`,
	} {
		if !strings.Contains(updatesSrc, want) {
			t.Errorf("web/dist/screens/updates.js missing Slice G1 token %q", want)
		}
	}
	if strings.Contains(updatesSrc, `"/api/v1/updates/upgrade"`) {
		t.Errorf("web/dist/screens/updates.js must delegate core upgrade to screens/upgrade.js")
	}

	upgradeSrc := readDistFile(t, "screens/upgrade.js")
	if errs := lintWebFile("screens/upgrade.js", upgradeSrc); len(errs) > 0 {
		t.Fatalf("web/dist/screens/upgrade.js lint violations: %v", errs)
	}
	for _, want := range []string{
		"export function renderUpgrade(",
		`from "../semver.js"`,
		"semverBump",
		"bumpBadgeTone",
		`"/api/v1/updates"`,
		`"/api/v1/updates/upgrade"`,
		"current_version",
		"latest_version",
		"update_available",
		"platform",
		"upgrade_error",
		`"Check again"`,
		`"Upgrade"`,
		"Skeleton(",
		"EmptyState(",
		"dg-bump-badge",
	} {
		if !strings.Contains(upgradeSrc, want) {
			t.Errorf("web/dist/screens/upgrade.js missing Slice G1 token %q", want)
		}
	}
	if primCount := len(rePrimaryCTA.FindAllString(upgradeSrc, -1)); primCount > 1 {
		t.Errorf("web/dist/screens/upgrade.js defines %d primary CTAs, want <= 1", primCount)
	}
}

func TestSliceG1TokensAndStylesContrast(t *testing.T) {
	tokensCSS := readDistFile(t, "tokens.css")
	light, dark := parseThemeBlocks(tokensCSS)
	pairs := [][2]string{
		{"bump-patch-bg", "bump-patch-fg"},
		{"bump-minor-bg", "bump-minor-fg"},
		{"bump-major-bg", "bump-major-fg"},
	}
	for themeName, palette := range map[string]map[string]string{"light": light, "dark": dark} {
		for _, pair := range pairs {
			bg, fg := palette[pair[0]], palette[pair[1]]
			if bg == "" || fg == "" {
				t.Errorf("%s theme missing SemVer bump token pair %s/%s", themeName, pair[0], pair[1])
				continue
			}
			if ratio := contrastRatio(bg, fg); ratio < 4.5 {
				t.Errorf("%s SemVer contrast (%s=%s, %s=%s) = %.2f:1, want >= 4.5:1", themeName, pair[0], bg, pair[1], fg, ratio)
			}
		}
	}

	appCSS := readDistFile(t, "app.css")
	if errs := lintWebFile("app.css", appCSS); len(errs) > 0 {
		t.Fatalf("web/dist/app.css lint violations: %v", errs)
	}
	for _, want := range []string{
		".dg-source-switch",
		".dg-source-pill",
		".dg-filter-toggle",
		".dg-bump-badge",
		".dg-bump--patch",
		".dg-bump--minor",
		".dg-bump--major",
	} {
		if !strings.Contains(appCSS, want) {
			t.Errorf("web/dist/app.css missing Slice G1 selector %q", want)
		}
	}

	iconsSrc := readDistFile(t, "icons.js")
	if !strings.Contains(iconsSrc, `"arrow-up-circle"`) {
		t.Errorf("web/dist/icons.js missing arrow-up-circle icon")
	}
}

func TestSliceG1ServerServesNewAssetsWithStrictCSP(t *testing.T) {
	distFS := web.DistFS()
	for _, rel := range []string{"source-switcher.js", "semver.js", "screens/upgrade.js"} {
		if _, err := fs.Stat(distFS, rel); err != nil {
			t.Errorf("web.DistFS() missing %s: %v", rel, err)
		}
	}

	srv, err := server.New(server.Options{
		Env: runtime.RuntimeEnv{HomeDir: t.TempDir(), StateDir: t.TempDir()},
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	for _, route := range []struct {
		path string
		want string
	}{
		{path: "/source-switcher.js", want: "export function SourceSwitcher"},
		{path: "/semver.js", want: "export function semverBump"},
		{path: "/screens/upgrade.js", want: "export function renderUpgrade"},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, route.path, nil)
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s status = %d, want 200", route.path, rec.Code)
			continue
		}
		if got := rec.Header().Get("Content-Security-Policy"); got != server.StrictCSP {
			t.Errorf("GET %s CSP = %q, want %q", route.path, got, server.StrictCSP)
		}
		if !strings.Contains(rec.Body.String(), route.want) {
			t.Errorf("GET %s body missing %q", route.path, route.want)
		}
	}
}
