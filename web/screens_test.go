package web_test

import (
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/hanzhad/delivery-gate/internal/runtime"
	"github.com/hanzhad/delivery-gate/internal/server"
	"github.com/hanzhad/delivery-gate/web"
)

var (
	rePrimaryCTA     = regexp.MustCompile(`variant\s*:\s*["']primary["']`)
	reForbiddenTerms = regexp.MustCompile(`(?i)\b(Tier 2|Provenance Ribbon|Effective Config)\b`)
	reScriptSrc      = regexp.MustCompile(`<script\s+type="module"\s+src="/app\.js"\s*></script>`)
	reTypeIconPair   = regexp.MustCompile(`["']?(skill|guard|preset|reviewer|forge|tracker|workspace|hooks|harness)["']?\s*:\s*["']([a-z0-9-]+)["']`)
)

func readDistFile(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("dist", filepath.FromSlash(rel)))
	if err != nil {
		t.Fatalf("read web/dist/%s: %v", rel, err)
	}
	return string(b)
}

func TestWave2ZoneBLintsAndAntiSlop(t *testing.T) {
	required := []string{
		"index.html",
		"app.css",
		"app.js",
		"entity-inspector.js",
		"source-switcher.js",
		"semver.js",
		"screens/projects.js",
		"screens/global.js",
		"screens/store.js",
		"screens/updates.js",
		"screens/upgrade.js",
	}
	distFS := web.DistFS()
	for _, rel := range required {
		t.Run("lint/"+rel, func(t *testing.T) {
			src := readDistFile(t, rel)
			if errs := lintWebFile(rel, src); len(errs) > 0 {
				t.Errorf("web/dist/%s lint violations: %v", rel, errs)
			}
			if m := reForbiddenTerms.FindString(src); m != "" {
				t.Errorf("web/dist/%s contains forbidden internal jargon %q", rel, m)
			}
			if _, err := fs.Stat(distFS, rel); err != nil {
				t.Errorf("web.DistFS() missing %s: %v", rel, err)
			}
		})
	}

	idx := readDistFile(t, "index.html")
	for _, want := range []string{`href="/tokens.css"`, `href="/kit.css"`, `href="/app.css"`} {
		if !strings.Contains(idx, want) {
			t.Errorf("index.html missing stylesheet link %s", want)
		}
	}
	if !reScriptSrc.MatchString(idx) {
		t.Errorf("index.html must load external module /app.js with zero inline script")
	}

	iconsSrc := readDistFile(t, "icons.js")
	validIcons := map[string]bool{}
	for _, m := range reIconKey.FindAllStringSubmatch(iconsSrc, -1) {
		validIcons[m[1]] = true
	}
	appSrc := readDistFile(t, "app.js")
	mapped := map[string]string{}
	for _, m := range reTypeIconPair.FindAllStringSubmatch(appSrc, -1) {
		mapped[m[1]] = m[2]
	}
	for _, kind := range []string{"skill", "guard", "preset", "reviewer", "forge", "tracker", "workspace", "hooks", "harness"} {
		iconName, ok := mapped[kind]
		if !ok {
			t.Errorf("app.js missing per-type SVG icon mapping for %q", kind)
			continue
		}
		if !validIcons[iconName] {
			t.Errorf("app.js maps %q to unknown icon %q not in icons.js", kind, iconName)
		}
	}
}

func TestWave2RouterAndScreenCoverage(t *testing.T) {
	checks := []struct {
		file  string
		wants []string
	}{
		{
			file: "app.js",
			wants: []string{
				"AppShell", "Modal", "Snackbar", "Button", "Icon",
				"Projects", "Global", "Store", "Installed", "Upgrade",
				"#/projects", "#/global", "#/store", "#/updates", "#/upgrade",
				"/api/v1/health", "X-DG-Token", "confirm_owner",
				"scrollTo(0, 0)", "data-theme",
			},
		},
		{
			file: "screens/projects.js",
			wants: []string{
				"/api/v1/projects", "/config", "/config/validate", "/inspector", "/rules-sync",
				"Connect project", "Presets", "Adapters", "Apps", "Skills", "Overridden",
				".env", "EntityInspector", "U.splitWorkbench", "Project configuration",
				"Override in this project", "Edit preset", "Push to GitHub",
				"Raw JSON", "Resolved", "Skeleton", "EmptyState",
			},
		},
		{
			file: "screens/global.js",
			wants: []string{
				"/api/v1/global", "/api/v1/global/config", "/api/v1/global/rules-sync",
				"Global Skills", "Global Guards", "System Health", "Sync rules",
				"exec_only", "Global configuration", "EntityInspector", "U.splitWorkbench", "Skeleton", "EmptyState",
			},
		},
		{
			file: "screens/store.js",
			wants: []string{
				"/api/v1/store/catalog", "EntityInspector", "U.splitWorkbench",
				"/api/v1/store/install", "/api/v1/store/register", "/api/v1/store/remove",
				"Official", "My Repos", "Local", "SourceSwitcher",
				"Register local", "Install", "Uninstall", "Skeleton", "EmptyState",
			},
		},
		{
			file: "screens/updates.js",
			wants: []string{
				"/api/v1/updates", "/api/v1/updates/all", "/api/v1/updates/apps", "/api/v1/updates/presets",
				"EntityInspector", "U.splitWorkbench", "Source changed", "Re-register", "Update", "Global", "Skeleton", "EmptyState",
			},
		},
	}
	for _, tc := range checks {
		t.Run(tc.file, func(t *testing.T) {
			src := readDistFile(t, tc.file)
			for _, w := range tc.wants {
				if !strings.Contains(src, w) {
					t.Errorf("web/dist/%s missing expected contract token %q", tc.file, w)
				}
			}
		})
	}
}

func TestWave2ParityMatrixFast(t *testing.T) {
	tokensCSS := readDistFile(t, "tokens.css")
	light, dark := parseThemeBlocks(tokensCSS)
	appSrc := readDistFile(t, "app.js")

	screens := []struct {
		name      string
		file      string
		maxPrimCT int
	}{
		{name: "projects", file: "screens/projects.js", maxPrimCT: 3},
		{name: "global", file: "screens/global.js", maxPrimCT: 1},
		{name: "store", file: "screens/store.js", maxPrimCT: 3},
		{name: "updates", file: "screens/updates.js", maxPrimCT: 1},
	}
	states := []string{"populated", "loading", "settling", "empty", "filtered", "error"}
	themes := []struct {
		name   string
		tokens map[string]string
	}{
		{name: "light", tokens: light},
		{name: "dark", tokens: dark},
	}

	for _, sc := range screens {
		src := readDistFile(t, sc.file)
		primCount := len(rePrimaryCTA.FindAllString(src, -1))
		if primCount > sc.maxPrimCT {
			t.Errorf("%s defines %d primary CTAs across its views, want <= %d", sc.file, primCount, sc.maxPrimCT)
		}
		for _, st := range states {
			for _, th := range themes {
				t.Run(sc.name+"/"+st+"/"+th.name, func(t *testing.T) {
					if th.tokens["primary"] == "" || th.tokens["surface"] == "" || th.tokens["on-surface"] == "" {
						t.Errorf("theme %s missing core tokens", th.name)
					}
					switch st {
					case "loading", "settling":
						if !strings.Contains(src, "Skeleton(") {
							t.Errorf("%s must render Skeleton during %s", sc.file, st)
						}
					case "empty":
						if !strings.Contains(src, "EmptyState(") {
							t.Errorf("%s must render EmptyState when empty", sc.file)
						}
						if !strings.Contains(appSrc, "!loading && !settling") && !strings.Contains(src, "!loading && !settling") {
							t.Errorf("%s must gate EmptyState on !loading && !settling", sc.file)
						}
					case "filtered":
						if !strings.Contains(appSrc, "scrollTo(0, 0)") {
							t.Errorf("router/filter must reset scroll to 0")
						}
					case "error":
						if !strings.Contains(src, "alert-triangle") && !strings.Contains(appSrc, "alert-triangle") {
							t.Errorf("%s error state must render vector alert-triangle icon", sc.file)
						}
					}
				})
			}
		}
	}
}

func TestServerServesEmbeddedWave2WithStrictCSP(t *testing.T) {
	home := t.TempDir()
	state := t.TempDir()
	srv, err := server.New(server.Options{
		Env: runtime.RuntimeEnv{HomeDir: home, StateDir: state},
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}

	routes := []struct {
		path     string
		wantType string
		wantBody string
	}{
		{path: "/", wantType: "text/html", wantBody: `/app.js`},
		{path: "/projects/acme", wantType: "text/html", wantBody: `/app.js`},
		{path: "/app.js", wantType: "javascript", wantBody: `AppShell`},
		{path: "/entity-inspector.js", wantType: "javascript", wantBody: `EntityInspector`},
		{path: "/app.css", wantType: "text/css", wantBody: `.dg-breadcrumb`},
		{path: "/kit.js", wantType: "javascript", wantBody: `export function AppShell`},
		{path: "/icons.js", wantType: "javascript", wantBody: `export function Icon`},
		{path: "/tokens.css", wantType: "text/css", wantBody: `--primary`},
		{path: "/kit.css", wantType: "text/css", wantBody: `.dg-rail`},
		{path: "/screens/projects.js", wantType: "javascript", wantBody: `Connect project`},
		{path: "/screens/global.js", wantType: "javascript", wantBody: `Global Skills`},
		{path: "/screens/store.js", wantType: "javascript", wantBody: `SourceSwitcher`},
		{path: "/screens/updates.js", wantType: "javascript", wantBody: `Re-register`},
		{path: "/screens/upgrade.js", wantType: "javascript", wantBody: `renderUpgrade`},
	}
	for _, tc := range routes {
		t.Run(tc.path, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			srv.Handler().ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("GET %s status = %d, want 200", tc.path, rec.Code)
			}
			if got := rec.Header().Get("Content-Security-Policy"); got != server.StrictCSP {
				t.Errorf("GET %s CSP = %q, want %q", tc.path, got, server.StrictCSP)
			}
			if got := rec.Header().Get("Cache-Control"); got != "no-store" {
				t.Errorf("GET %s Cache-Control = %q, want no-store", tc.path, got)
			}
			if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
				t.Errorf("GET %s X-Content-Type-Options = %q, want nosniff", tc.path, got)
			}
			if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, tc.wantType) {
				t.Errorf("GET %s Content-Type = %q, want substring %q", tc.path, ct, tc.wantType)
			}
			if !strings.Contains(rec.Body.String(), tc.wantBody) {
				t.Errorf("GET %s body missing %q", tc.path, tc.wantBody)
			}
		})
	}
}

func TestProjectDetailResolvesProjectItems(t *testing.T) {
	src := readDistFile(t, "screens/projects.js")
	start := strings.Index(src, "function detail(")
	if start < 0 {
		t.Fatalf("could not locate detail() in screens/projects.js")
	}
	body := src[start:]
	for _, want := range []string{
		`/inspector`,
		`/config`,
		`ins?.apps`,
		`ins?.presets`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("projects.js detail() missing project item resolution %q", want)
		}
	}
	if strings.Contains(body, `"/api/v1/global"`) {
		t.Errorf("projects.js detail() must not mix /api/v1/global items into project view")
	}
}

func TestStoreSearchPreservesInputFocus(t *testing.T) {
	src := readDistFile(t, "screens/store.js")
	start := strings.Index(src, "function catalog(")
	end := strings.Index(src, "function detail(")
	if start < 0 || end <= start {
		t.Fatalf("could not locate catalog() in screens/store.js")
	}
	body := src[start:end]
	if !strings.Contains(body, "results.replaceChildren(") {
		t.Errorf("store.js catalog() must update a dedicated results container via results.replaceChildren()")
	}
	drawResIdx := strings.Index(body, "const drawRes=")
	mainIdx := strings.Index(body, "main.replaceChildren(")
	if drawResIdx < 0 || mainIdx < 0 || mainIdx < drawResIdx {
		t.Fatalf("store.js catalog() must mount main.replaceChildren() once outside drawRes")
	}
	drawResBody := body[drawResIdx:mainIdx]
	if strings.Contains(drawResBody, "main.replaceChildren(") || strings.Contains(drawResBody, "dg-sq") {
		t.Errorf("store.js drawRes must not unmount or rebuild #dg-sq on filter updates")
	}
	if !strings.Contains(body, `id:"dg-sq"`) || !strings.Contains(body, "drawRes()") {
		t.Errorf("store.js #dg-sq input must trigger drawRes()")
	}
}

func TestGlobalGuardsEnabledStatusUI(t *testing.T) {
	globalSrc := readDistFile(t, "screens/global.js")
	if !strings.Contains(globalSrc, "g.enabled") {
		t.Errorf("web/dist/screens/global.js must inspect g.enabled for Global Guards status")
	}
	for _, label := range []string{`"Enabled"`, `"Disabled"`} {
		if !strings.Contains(globalSrc, label) {
			t.Errorf("web/dist/screens/global.js must render %s status in Global Guards card", label)
		}
	}
}

func TestGlobalScreenSystemProtectionAndToggles(t *testing.T) {
	globalSrc := readDistFile(t, "screens/global.js")
	for _, want := range []string{
		"System Protection",
		"is_system",
		"/api/v1/global/apps/",
		"/toggle",
		"confirm_owner",
	} {
		if !strings.Contains(globalSrc, want) {
			t.Errorf("web/dist/screens/global.js missing expected S12 toggle contract %q", want)
		}
	}
}

func TestProjectScreenAppTogglesAndNoDiffCheck(t *testing.T) {
	projSrc := readDistFile(t, "screens/projects.js")
	for _, want := range []string{
		"/apps/",
		"/toggle",
		"confirm_owner",
	} {
		if !strings.Contains(projSrc, want) {
			t.Errorf("web/dist/screens/projects.js missing expected S12 project toggle contract %q", want)
		}
	}
	for _, forbidden := range []string{
		"Diff check",
		"/diff-check",
	} {
		if strings.Contains(projSrc, forbidden) {
			t.Errorf("web/dist/screens/projects.js must omit obsolete %q", forbidden)
		}
	}
}
