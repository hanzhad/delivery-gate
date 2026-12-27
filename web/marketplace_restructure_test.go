package web_test

import (
	"regexp"
	"strings"
	"testing"
)

func TestMarketplaceRestructureRoleTokensAndContrast(t *testing.T) {
	css := readDistFile(t, "tokens.css")
	light, dark := parseThemeBlocks(css)

	wantLight := map[string]string{
		"role-guard":             "#B42318",
		"role-guard-tint":        "#FEF3F2",
		"on-role-guard-tint":     "#7A271A",
		"role-forge":             "#1D4ED8",
		"role-forge-tint":        "#EFF6FF",
		"on-role-forge-tint":     "#1E3A8A",
		"role-workspace":         "#0F766E",
		"role-workspace-tint":    "#F0FDFA",
		"on-role-workspace-tint": "#115E59",
		"role-reviewer":          "#6D28D9",
		"role-reviewer-tint":     "#F5F3FF",
		"on-role-reviewer-tint":  "#4C1D95",
		"role-hooks":             "#B45309",
		"role-hooks-tint":        "#FFFBEB",
		"on-role-hooks-tint":     "#78350F",
	}
	wantDark := map[string]string{
		"role-guard":             "#F97066",
		"role-guard-tint":        "#2E1514",
		"on-role-guard-tint":     "#FDA29B",
		"role-forge":             "#60A5FA",
		"role-forge-tint":        "#132238",
		"on-role-forge-tint":     "#93C5FD",
		"role-workspace":         "#2DD4BF",
		"role-workspace-tint":    "#112928",
		"on-role-workspace-tint": "#5EEAD4",
		"role-reviewer":          "#A78BFA",
		"role-reviewer-tint":     "#211936",
		"on-role-reviewer-tint":  "#C4B5FD",
		"role-hooks":             "#FBBF24",
		"role-hooks-tint":        "#2B2110",
		"on-role-hooks-tint":     "#FCD34D",
	}

	for key, want := range wantLight {
		if got := light[key]; got != want {
			t.Errorf("light --%s = %q, want %q", key, got, want)
		}
	}
	for key, want := range wantDark {
		if got := dark[key]; got != want {
			t.Errorf("dark --%s = %q, want %q", key, got, want)
		}
	}

	roles := []string{"guard", "forge", "workspace", "reviewer", "hooks"}
	for themeName, palette := range map[string]map[string]string{"light": light, "dark": dark} {
		for _, role := range roles {
			bgKey := "role-" + role + "-tint"
			fgKey := "on-role-" + role + "-tint"
			bg, fg := palette[bgKey], palette[fgKey]
			if bg == "" || fg == "" {
				t.Errorf("%s theme missing role token pair %s/%s", themeName, bgKey, fgKey)
				continue
			}
			if ratio := contrastRatio(bg, fg); ratio < 4.5 {
				t.Errorf("%s role contrast (%s=%s, %s=%s) = %.2f:1, want >= 4.5:1", themeName, bgKey, bg, fgKey, fg, ratio)
			}
		}
	}
}

func TestMarketplaceRestructureIcons(t *testing.T) {
	src := readDistFile(t, "icons.js")
	if errs := lintWebFile("icons.js", src); len(errs) > 0 {
		t.Fatalf("web/dist/icons.js lint violations: %v", errs)
	}

	iconSet := map[string]bool{}
	for _, m := range reIconKey.FindAllStringSubmatch(src, -1) {
		iconSet[m[1]] = true
	}
	for _, name := range []string{"box", "book-open", "key", "grid"} {
		if !iconSet[name] {
			t.Errorf("web/dist/icons.js missing vector icon path definition for %q", name)
		}
	}
}

func TestMarketplaceRestructureCatalogViewContract(t *testing.T) {
	src := readDistFile(t, "catalog-view.js")
	if errs := lintWebFile("catalog-view.js", src); len(errs) > 0 {
		t.Fatalf("web/dist/catalog-view.js lint violations: %v", errs)
	}

	for _, want := range []string{
		"export const OFFICIAL_CATALOG_CATEGORIES",
		"export const APP_DOMAINS",
		"export function shortArtifactName(",
		"export function appDomainOf(",
		"export function presetGroupOf(",
		"dg-card-preset",
		"dg-card-skill",
		"dg-card-harness",
		"dg-card-app",
		"dg-registry-banner",
		"dg-apps-filter-bar",
		"Global Security",
		"Project Workflows",
		"playbook / zero-code",
		"binary",
		"declarative",
		"Requires API key",
		"In:",
		"Standalone",
		"Included in presets",
		"Security & Malware",
		"Git & PR",
		"Trackers",
		"Workspaces",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("web/dist/catalog-view.js missing contract token %q", want)
		}
	}

	reOfficialCats := regexp.MustCompile(`(?s)export\s+const\s+OFFICIAL_CATALOG_CATEGORIES\s*=\s*\[(.*?)\];`)
	m := reOfficialCats.FindStringSubmatch(src)
	if len(m) < 2 {
		t.Fatalf("web/dist/catalog-view.js missing OFFICIAL_CATALOG_CATEGORIES array definition")
	}
	body := m[1]
	if strings.Contains(body, `"projects"`) {
		t.Errorf("OFFICIAL_CATALOG_CATEGORIES must not include \"projects\"")
	}
	reCatID := regexp.MustCompile(`id\s*:\s*"([a-z]+)"`)
	var gotOrder []string
	for _, idMatch := range reCatID.FindAllStringSubmatch(body, -1) {
		gotOrder = append(gotOrder, idMatch[1])
	}
	wantOrder := []string{"presets", "skills", "harnesses", "apps", "all"}
	if strings.Join(gotOrder, ",") != strings.Join(wantOrder, ",") {
		t.Errorf("OFFICIAL_CATALOG_CATEGORIES order = %v, want %v", gotOrder, wantOrder)
	}
}

func TestMarketplaceRestructureAppCSSContract(t *testing.T) {
	src := readDistFile(t, "app.css")
	if errs := lintWebFile("app.css", src); len(errs) > 0 {
		t.Fatalf("web/dist/app.css lint violations: %v", errs)
	}

	for _, sel := range []string{
		".dg-registry-banner",
		".dg-apps-filter-bar",
		".dg-card-preset",
		".dg-card-skill",
		".dg-card-harness",
		".dg-card-app",
		".dg-role-guard",
		".dg-role-forge",
		".dg-role-workspace",
		".dg-role-reviewer",
		".dg-role-hooks",
		".dg-role-badge--guard",
		".dg-role-badge--forge",
		".dg-role-badge--workspace",
		".dg-role-badge--reviewer",
		".dg-role-badge--hooks",
		".dg-api-key-badge",
		".dg-source-inline",
	} {
		if !strings.Contains(src, sel) {
			t.Errorf("web/dist/app.css missing required selector %q", sel)
		}
	}
}

func TestMarketplaceRestructureStoreScreenContract(t *testing.T) {
	src := readDistFile(t, "screens/store.js")
	if errs := lintWebFile("screens/store.js", src); len(errs) > 0 {
		t.Fatalf("web/dist/screens/store.js lint violations: %v", errs)
	}

	if !regexp.MustCompile(`\btab\s*=\s*"official"`).MatchString(src) {
		t.Errorf(`web/dist/screens/store.js must default tab to "official"`)
	}
	if !regexp.MustCompile(`\bcategory\s*=\s*"presets"`).MatchString(src) {
		t.Errorf(`web/dist/screens/store.js must default category to "presets"`)
	}
	if !regexp.MustCompile(`meta\?\.\s*description\s*\|\|\s*meta\?\.\s*summary`).MatchString(src) {
		t.Errorf("web/dist/screens/store.js must read meta?.description || meta?.summary")
	}
	for _, want := range []string{
		"OFFICIAL_CATALOG_CATEGORIES",
		"requires_apps",
		"richCards: true",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("web/dist/screens/store.js missing contract token %q", want)
		}
	}
}
