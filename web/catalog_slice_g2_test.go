package web_test

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hanzhad/delivery-gate/internal/runtime"
	"github.com/hanzhad/delivery-gate/internal/server"
	"github.com/hanzhad/delivery-gate/web"
)

func TestSliceG2TagPaletteContract(t *testing.T) {
	src := readDistFile(t, "tag-palette.js")
	if errs := lintWebFile("tag-palette.js", src); len(errs) > 0 {
		t.Fatalf("web/dist/tag-palette.js lint violations: %v", errs)
	}
	for _, want := range []string{
		"export const TAG_PALETTE_SIZE",
		"export const SEMANTIC_TAG_INDEX",
		"export function hashTag(",
		"export function tagColorIndex(",
		"export function tagClass(",
		"export function normalizeTags(",
		"export function partitionTags(",
		"dg-tag--",
		"minCount = 5",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("web/dist/tag-palette.js missing contract token %q", want)
		}
	}
}

func TestSliceG2CatalogViewContract(t *testing.T) {
	src := readDistFile(t, "catalog-view.js")
	if errs := lintWebFile("catalog-view.js", src); len(errs) > 0 {
		t.Fatalf("web/dist/catalog-view.js lint violations: %v", errs)
	}
	for _, want := range []string{
		`from "./tag-palette.js"`,
		`from "./semver.js"`,
		"export const CATALOG_CATEGORIES",
		"export function itemCategory(",
		"export function buildFolderTree(",
		"export function isEngineIncompatible(",
		"export function CatalogView(",
		`"All"`,
		`"Apps"`,
		`"Skills"`,
		`"Presets"`,
		`"Projects"`,
		`"Harnesses"`,
		"preset_type",
		"folder",
		"dg-catalog",
		"dg-catalog-side",
		"dg-catalog-grid",
		"dg-catalog-card",
		"dg-catalog-folder-tree",
		"dg-tag-more",
		"+ More",
		"dg-catalog-card-meta",
		"renderBadge",
		"dg-compat-badge",
		"Requires engine >=",
		"#/upgrade",
		"Upgrade",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("web/dist/catalog-view.js missing contract token %q", want)
		}
	}
	for _, forbidden := range []string{"dg-card-tech", "Technical details"} {
		if strings.Contains(src, forbidden) {
			t.Errorf("web/dist/catalog-view.js must not contain %q", forbidden)
		}
	}
}

func TestSliceG2TokensAndStylesContrast(t *testing.T) {
	tokensCSS := readDistFile(t, "tokens.css")
	light, dark := parseThemeBlocks(tokensCSS)
	for themeName, palette := range map[string]map[string]string{"light": light, "dark": dark} {
		for i := 0; i < 10; i++ {
			bgKey := fmt.Sprintf("tag-%d-bg", i)
			fgKey := fmt.Sprintf("tag-%d-fg", i)
			bg, fg := palette[bgKey], palette[fgKey]
			if bg == "" || fg == "" {
				t.Errorf("%s theme missing tag token pair %s/%s", themeName, bgKey, fgKey)
				continue
			}
			if ratio := contrastRatio(bg, fg); ratio < 4.5 {
				t.Errorf("%s tag contrast (%s=%s, %s=%s) = %.2f:1, want >= 4.5:1", themeName, bgKey, bg, fgKey, fg, ratio)
			}
		}
	}

	appCSS := readDistFile(t, "app.css")
	if errs := lintWebFile("app.css", appCSS); len(errs) > 0 {
		t.Fatalf("web/dist/app.css lint violations: %v", errs)
	}
	for _, want := range []string{
		".dg-tag",
		".dg-tag--0",
		".dg-tag--9",
		".dg-tag-more",
		".dg-catalog",
		".dg-catalog-side",
		".dg-catalog-grid",
		".dg-catalog-card",
		".dg-catalog-folder-tree",
		".dg-catalog-card-meta",
		".dg-compat-badge",
	} {
		if !strings.Contains(appCSS, want) {
			t.Errorf("web/dist/app.css missing Slice G2 selector %q", want)
		}
	}
	if strings.Contains(appCSS, ".dg-card-tech") {
		t.Errorf("web/dist/app.css must not contain %q", ".dg-card-tech")
	}
}

func TestSliceG2ScreensIntegrateCatalogView(t *testing.T) {
	storeSrc := readDistFile(t, "screens/store.js")
	for _, want := range []string{
		`from "../catalog-view.js"`,
		"CatalogView(",
		"SourceSwitcher(",
		"engine_version",
		"showCompat: true",
		"min_engine_version",
	} {
		if !strings.Contains(storeSrc, want) {
			t.Errorf("web/dist/screens/store.js missing Slice G2 token %q", want)
		}
	}

	updatesSrc := readDistFile(t, "screens/updates.js")
	for _, want := range []string{
		`from "../catalog-view.js"`,
		"CatalogView(",
		"SourceSwitcher(",
		"preset_type",
		"folder",
	} {
		if !strings.Contains(updatesSrc, want) {
			t.Errorf("web/dist/screens/updates.js missing Slice G2 token %q", want)
		}
	}
}

func TestSliceG2ServerServesAssetsAndEngineVersion(t *testing.T) {
	distFS := web.DistFS()
	for _, rel := range []string{"tag-palette.js", "catalog-view.js"} {
		if _, err := fs.Stat(distFS, rel); err != nil {
			t.Errorf("web.DistFS() missing %s: %v", rel, err)
		}
	}

	srv, err := server.New(server.Options{
		Env:     runtime.RuntimeEnv{HomeDir: t.TempDir(), StateDir: t.TempDir()},
		Version: "2.4.1",
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	for _, route := range []struct {
		path string
		want string
	}{
		{path: "/tag-palette.js", want: "export function tagColorIndex"},
		{path: "/catalog-view.js", want: "export function CatalogView"},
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

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/api/v1/store/catalog", nil)
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/store/catalog status = %d, want 200", rec.Code)
	}
	var payload map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatalf("decode catalog response: %v", err)
	}
	if got, _ := payload["engine_version"].(string); got != "2.4.1" {
		t.Errorf("GET /api/v1/store/catalog engine_version = %q, want %q", got, "2.4.1")
	}
}
