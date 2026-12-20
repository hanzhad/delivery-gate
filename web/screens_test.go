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
		"screens/projects.js",
		"screens/global.js",
		"screens/store.js",
		"screens/updates.js",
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
				"Projects", "Global", "Store", "Updates",
				"#/projects", "#/global", "#/store", "#/updates",
				"/api/v1/health", "X-DG-Token", "confirm_owner",
				"scrollTo(0, 0)", "data-theme",
			},
		},
		{
			file: "screens/projects.js",
			wants: []string{
				"/api/v1/projects", "/config", "/config/validate", "/inspector", "/rules-sync", "/diff-check",
				"Connect project", "All active", "This project", "Global",
				".env", "README", "Rules", "Skill", "Settings",
				"Override in this project", "Edit preset", "Push to GitHub",
				"Form", "Raw JSON", "Resolved", "Skeleton", "EmptyState",
			},
		},
		{
			file: "screens/global.js",
			wants: []string{
				"/api/v1/global", "/api/v1/global/config", "/api/v1/global/rules-sync",
				"Global Skills", "Global Guards", "System Health", "Sync rules",
				"exec_only", "Edit config", "Skeleton", "EmptyState",
			},
		},
		{
			file: "screens/store.js",
			wants: []string{
				"/api/v1/store/catalog", "/api/v1/store/readme",
				"/api/v1/store/install", "/api/v1/store/register", "/api/v1/store/remove",
				"Official", "My Repos (Private)", "Local",
				"Register local", "Install", "Remove", "Skeleton", "EmptyState",
			},
		},
		{
			file: "screens/updates.js",
			wants: []string{
				"/api/v1/updates", "/api/v1/updates/apps", "/api/v1/updates/presets", "/api/v1/updates/upgrade",
				"Source changed", "Re-register", "Upgrade", "Skeleton", "EmptyState",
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
		{name: "store", file: "screens/store.js", maxPrimCT: 2},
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
		{path: "/app.css", wantType: "text/css", wantBody: `.dg-breadcrumb`},
		{path: "/kit.js", wantType: "javascript", wantBody: `export function AppShell`},
		{path: "/icons.js", wantType: "javascript", wantBody: `export function Icon`},
		{path: "/tokens.css", wantType: "text/css", wantBody: `--primary`},
		{path: "/kit.css", wantType: "text/css", wantBody: `.dg-rail`},
		{path: "/screens/projects.js", wantType: "javascript", wantBody: `Connect project`},
		{path: "/screens/global.js", wantType: "javascript", wantBody: `Global Skills`},
		{path: "/screens/store.js", wantType: "javascript", wantBody: `My Repos (Private)`},
		{path: "/screens/updates.js", wantType: "javascript", wantBody: `Re-register`},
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

func TestProjectDetailResolvesGlobalItems(t *testing.T) {
	src := readDistFile(t, "screens/projects.js")
	start := strings.Index(src, "function detail(")
	if start < 0 {
		t.Fatalf("could not locate detail() in screens/projects.js")
	}
	body := src[start:]
	for _, want := range []string{
		`"/api/v1/global"`,
		`gl?.apps`,
		`gl?.skills`,
		`gl?.guards`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("projects.js detail() missing global item fallback %q", want)
		}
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

	projectsSrc := readDistFile(t, "screens/projects.js")
	start := strings.Index(projectsSrc, "function collectItems(")
	end := strings.Index(projectsSrc, "function overview(")
	if start < 0 || end <= start {
		t.Fatalf("could not locate collectItems() in screens/projects.js")
	}
	collectBody := projectsSrc[start:end]
	reEnabledFilter := regexp.MustCompile(`gl\?\.guards[^\n;]*g\.enabled\s*!==\s*false|gl\?\.guards[^\n;]*g\.enabled`)
	if !reEnabledFilter.MatchString(collectBody) {
		t.Errorf("web/dist/screens/projects.js collectItems() must filter gl?.guards for enabled guards (g.enabled !== false)")
	}
}
