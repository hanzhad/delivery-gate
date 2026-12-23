package web_test

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/hanzhad/delivery-gate/internal/runtime"
	"github.com/hanzhad/delivery-gate/internal/server"
	"github.com/hanzhad/delivery-gate/web"
)

var reSliceG3HexColor = regexp.MustCompile(`#[0-9a-fA-F]{3,8}\b`)

func TestSliceG3EntityModalContract(t *testing.T) {
	src := readDistFile(t, "entity-modal.js")
	if errs := lintWebFile("entity-modal.js", src); len(errs) > 0 {
		t.Fatalf("web/dist/entity-modal.js lint violations: %v", errs)
	}
	if m := reSliceG3HexColor.FindString(src); m != "" {
		t.Errorf("web/dist/entity-modal.js contains raw hex color %q", m)
	}
	if m := reNullInReplaceChildren.FindString(src); m != "" {
		t.Errorf("web/dist/entity-modal.js passes nullable ternary directly to replaceChildren: %s", m)
	}
	for _, want := range []string{
		"export function openEntityModal(",
		"ctx.openModal(",
		"dg-entity-modal",
		"dg-modal-crumbs",
		"dg-modal-crumb-btn",
		"trail",
		"dg-accordion",
		"dg-accordion-summary",
		"dg-accordion-body",
		`el("details"`,
		"/api/v1/presets/inspect",
		"/api/v1/apps/",
		"/docs",
		"/api/v1/store/readme",
		"U.toggleSwitch(",
		"onToggleGlobal",
		"README",
		"AGENTS.md",
		"SKILL.md",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("web/dist/entity-modal.js missing contract token %q", want)
		}
	}
}

func TestSliceG3CatalogViewClickAndGlobalToggleContract(t *testing.T) {
	src := readDistFile(t, "catalog-view.js")
	if errs := lintWebFile("catalog-view.js", src); len(errs) > 0 {
		t.Fatalf("web/dist/catalog-view.js lint violations: %v", errs)
	}
	for _, want := range []string{
		"dg-catalog-card--clickable",
		"renderBadge",
		`closest("button,a,summary,details,[role=`,
		"onSelect(it)",
	} {
		if !strings.Contains(src, want) {
			t.Errorf("web/dist/catalog-view.js missing Slice G3 token %q", want)
		}
	}
}

func TestSliceG3ScreensIntegrateEntityModalAndGlobalToggles(t *testing.T) {
	storeSrc := readDistFile(t, "screens/store.js")
	if errs := lintWebFile("screens/store.js", storeSrc); len(errs) > 0 {
		t.Fatalf("web/dist/screens/store.js lint violations: %v", errs)
	}
	for _, want := range []string{
		`from "../entity-modal.js"`,
		"openEntityModal(",
	} {
		if !strings.Contains(storeSrc, want) {
			t.Errorf("web/dist/screens/store.js missing Slice G3 token %q", want)
		}
	}
	catIdx := strings.Index(storeSrc, "function catalog(")
	detIdx := strings.Index(storeSrc, "function detail(")
	if catIdx < 0 || detIdx <= catIdx {
		t.Fatalf("web/dist/screens/store.js missing catalog() before detail()")
	}
	catalogBody := storeSrc[catIdx:detIdx]
	if !strings.Contains(catalogBody, "openEntityModal(") {
		t.Errorf("web/dist/screens/store.js catalog() must call openEntityModal() to preserve filter/scroll context")
	}
	if strings.Contains(catalogBody, "ctx.navigate(`#/store/") {
		t.Errorf("web/dist/screens/store.js catalog() must not navigate away on card click")
	}

	updatesSrc := readDistFile(t, "screens/updates.js")
	if errs := lintWebFile("screens/updates.js", updatesSrc); len(errs) > 0 {
		t.Fatalf("web/dist/screens/updates.js lint violations: %v", errs)
	}
	for _, want := range []string{
		`from "../entity-modal.js"`,
		"openEntityModal(",
		"renderBadge",
		"onToggleGlobal",
		"Update app",
		"Update preset",
		"/api/v1/global/apps/",
		"/toggle",
		"/api/v1/global/config",
		"used_in_global",
	} {
		if !strings.Contains(updatesSrc, want) {
			t.Errorf("web/dist/screens/updates.js missing Slice G3 token %q", want)
		}
	}
	for _, forbidden := range []string{"renderGlobalToggle:", "renderActions:"} {
		if strings.Contains(updatesSrc, forbidden) {
			t.Errorf("web/dist/screens/updates.js must not contain %q", forbidden)
		}
	}
}

func TestSliceG3CSSAndServerAssets(t *testing.T) {
	appCSS := readDistFile(t, "app.css")
	if errs := lintWebFile("app.css", appCSS); len(errs) > 0 {
		t.Fatalf("web/dist/app.css lint violations: %v", errs)
	}
	for _, want := range []string{
		".dg-entity-modal",
		".dg-modal-crumbs",
		".dg-modal-crumb-btn",
		".dg-accordion",
		".dg-accordion-summary",
		".dg-accordion-body",
		".dg-card-global-toggle",
		".dg-catalog-card--clickable",
	} {
		if !strings.Contains(appCSS, want) {
			t.Errorf("web/dist/app.css missing Slice G3 selector %q", want)
		}
	}
	desktopApp := desktopCSS(appCSS)
	for _, sel := range []string{".dg-modal:has(.dg-entity-modal)", ".dg-entity-modal-body"} {
		rule, ok := cssRule(desktopApp, sel)
		if !ok {
			t.Errorf("web/dist/app.css missing %s rule", sel)
			continue
		}
		if !strings.Contains(compactCSS(rule), "min-height:") {
			t.Errorf("web/dist/app.css %s must set min-height:, got %q", sel, rule)
		}
	}

	distFS := web.DistFS()
	if _, err := fs.Stat(distFS, "entity-modal.js"); err != nil {
		t.Fatalf("web.DistFS() missing entity-modal.js: %v", err)
	}

	srv, err := server.New(server.Options{
		Env:     runtime.RuntimeEnv{HomeDir: t.TempDir(), StateDir: t.TempDir()},
		Version: "2.4.1",
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/entity-modal.js", nil)
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /entity-modal.js status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("Content-Security-Policy"); got != server.StrictCSP {
		t.Errorf("GET /entity-modal.js CSP = %q, want %q", got, server.StrictCSP)
	}
	if !strings.Contains(rec.Body.String(), "export function openEntityModal") {
		t.Errorf("GET /entity-modal.js body missing export function openEntityModal")
	}
}
